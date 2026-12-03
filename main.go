package main

import (
	"context"
	"net/http"
	"os"
	"time"

	"github.com/Kaese72/authentication/internal/apitokenwebapp"
	"github.com/Kaese72/authentication/internal/cloudclient"
	"github.com/Kaese72/authentication/internal/config"
	"github.com/Kaese72/authentication/internal/logging"
	"github.com/Kaese72/authentication/internal/persistence/mariadb"
	"github.com/Kaese72/authentication/internal/restwebapp"
	"github.com/Kaese72/authentication/internal/setupwebapp"
	"github.com/Kaese72/authentication/internal/userwebapp"
	"github.com/Kaese72/authentication/usertoken"
	"github.com/Kaese72/huemie-lib/k8sauth"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humamux"
	"github.com/gorilla/mux"

	"github.com/Kaese72/huemie-lib/health"
	"github.com/Kaese72/huemie-lib/telemetry"
	_ "github.com/go-sql-driver/mysql"
)

// internalTrustedServiceAccountNames are the only Kubernetes ServiceAccounts
// allowed to call the internal listener (mint an impersonation token) --
// see k8sauth.RequireServiceAccount. Hardcoded, not configuration: who may
// impersonate another user is a security boundary of this service, not a
// per-deployment knob.
var internalTrustedServiceAccountNames = []string{"chatbot"}

// apiTokenIntrospectionServiceAccountNames are the only Kubernetes
// ServiceAccounts allowed to introspect API tokens, i.e. the services that
// accept them (usertoken.AcceptAPITokens). Kept apart from
// internalTrustedServiceAccountNames so that accepting API tokens never also
// grants the right to impersonate. Each of these needs its own
// ServiceAccount: never add "default", which every pod without one runs as.
var apiTokenIntrospectionServiceAccountNames = []string{"device-store", "ittt-orchestrator", "adapter-attendant", "chatbot"}

func main() {
	shutdownTelemetry := telemetry.Setup(context.Background(), "authentication")
	defer shutdownTelemetry(context.Background())

	if err := config.Loaded.Validate(); err != nil {
		logging.Error(err.Error(), context.TODO())
		os.Exit(1)
	}

	dbPersistence, err := mariadb.NewMariadbPersistence(config.Loaded.Database)
	if err != nil {
		logging.Error(err.Error(), context.Background())
		os.Exit(1)
	}

	// Probes on their own port: /livez never looks at MariaDB (a restart
	// would not bring it back), /readyz does, so the pod leaves its Service
	// while MariaDB is unreachable and returns once it is.
	health.Serve(health.DefaultAddr, map[string]health.Check{"mariadb": dbPersistence.Ping})

	keyBytes, err := os.ReadFile(config.Loaded.Auth.RSAPrivateKeyPath)
	if err != nil {
		logging.Error("failed to read RSA private key: "+err.Error(), context.Background())
		os.Exit(1)
	}
	privateKey, err := restwebapp.ParseRSAPrivateKey(keyBytes)
	if err != nil {
		logging.Error("failed to parse RSA private key: "+err.Error(), context.Background())
		os.Exit(1)
	}

	useTokenExpiry := time.Duration(config.Loaded.Auth.UseTokenExpiryMinutes) * time.Minute
	refreshTokenExpiry := time.Duration(config.Loaded.Auth.RefreshTokenExpiryDays) * 24 * time.Hour

	cloud := cloudclient.New(config.Loaded.Cloud.ConnectClientURL, config.Loaded.Cloud.ServiceAccountTokenPath)
	cloudStateExpiry := time.Duration(config.Loaded.Cloud.StateExpiryMinutes) * time.Minute
	cloudAccessGrace := time.Duration(config.Loaded.Cloud.AccessGraceHours) * time.Hour
	impersonationTokenExpiry := time.Duration(config.Loaded.Internal.ImpersonationTokenExpirySeconds) * time.Second

	webapp := restwebapp.NewWebApp(dbPersistence, privateKey, config.Loaded.Auth.RefreshSecret, useTokenExpiry, refreshTokenExpiry, cloud, cloudStateExpiry, cloudAccessGrace, impersonationTokenExpiry)
	setupWebapp := setupwebapp.NewWebApp(dbPersistence)
	userWebapp := userwebapp.NewWebApp(dbPersistence, &privateKey.PublicKey, cloud, cloudStateExpiry)
	apiTokenWebapp := apitokenwebapp.NewWebApp(dbPersistence)

	router := mux.NewRouter()
	// usertoken.Middleware refuses API tokens: they must never be usable
	// against this service, or a token could manage tokens, users and
	// passwords. Do not switch this to usertoken.AcceptAPITokens.
	router.Use(usertoken.Middleware(
		&privateKey.PublicKey,
		"/authentication-service/v0/authentication/login",
		"/authentication-service/v0/authentication/logout",
		"/authentication-service/v0/authentication/cloud/",
		"/authentication-service/v0/setup/",
		"/authentication-service/docs",
		"/authentication-service/openapi",
	))
	humaConfig := huma.DefaultConfig("authentication", "1.0.0")
	humaConfig.OpenAPIPath = "/authentication-service/openapi"
	humaConfig.DocsPath = "/authentication-service/docs"
	api := humamux.New(router, humaConfig)

	huma.Post(api, "/authentication-service/v0/authentication/login", webapp.Login)
	huma.Post(api, "/authentication-service/v0/authentication/logout", webapp.Logout)
	huma.Get(api, "/authentication-service/v0/authentication/cloud/status", webapp.CloudStatus)
	huma.Post(api, "/authentication-service/v0/authentication/cloud/start", webapp.CloudStart)
	huma.Post(api, "/authentication-service/v0/authentication/cloud/complete", webapp.CloudComplete)

	huma.Get(api, "/authentication-service/v0/setup/status", setupWebapp.SetupStatus)
	huma.Post(api, "/authentication-service/v0/setup/user", setupWebapp.SetupUser)

	huma.Get(api, "/authentication-service/v0/permissions/resources", userWebapp.ListResources)

	huma.Get(api, "/authentication-service/v0/users", userWebapp.ListUsers)
	huma.Post(api, "/authentication-service/v0/users", userWebapp.CreateUser)
	huma.Get(api, "/authentication-service/v0/users/{id}", userWebapp.GetUser)
	huma.Put(api, "/authentication-service/v0/users/{id}", userWebapp.UpdateUser)
	huma.Put(api, "/authentication-service/v0/users/{id}/permissions/{resource}", userWebapp.UpdateUserPermissions)
	huma.Put(api, "/authentication-service/v0/users/{id}/admin", userWebapp.SetUserAdmin)
	huma.Post(api, "/authentication-service/v0/users/{id}/cloud/link/start", userWebapp.LinkCloudStart)
	huma.Post(api, "/authentication-service/v0/users/{id}/cloud/link/complete", userWebapp.LinkCloudComplete)
	huma.Delete(api, "/authentication-service/v0/users/{id}", userWebapp.DeleteUser)
	huma.Put(api, "/authentication-service/v0/users/me/update-password", userWebapp.UpdateMyPassword)

	huma.Get(api, "/authentication-service/v0/users/me/api-tokens", apiTokenWebapp.ListMyAPITokens)
	huma.Post(api, "/authentication-service/v0/users/me/api-tokens", apiTokenWebapp.CreateMyAPIToken)
	huma.Delete(api, "/authentication-service/v0/users/me/api-tokens/{tokenId}", apiTokenWebapp.DeleteMyAPIToken)

	clientset, err := k8sauth.NewInClusterClientset(config.Loaded.Kubernetes.ApiserverProxyURL)
	if err != nil {
		logging.Error("failed to build in-cluster Kubernetes clientset: "+err.Error(), context.TODO())
		os.Exit(1)
	}

	// debug.namespace is a local-development-only override (see
	// DebugConfig): outside a real pod there is no
	// /var/run/secrets/kubernetes.io/serviceaccount/namespace file for
	// k8sauth.CurrentNamespace to read, so it must be supplied explicitly
	// instead. Never set in a real deployment, where the real namespace is
	// always used.
	namespace := config.Loaded.Debug.Namespace
	if namespace == "" {
		namespace, err = k8sauth.CurrentNamespace()
		if err != nil {
			logging.Error("failed to determine this pod's own namespace: "+err.Error(), context.TODO())
			os.Exit(1)
		}
	}
	requireImpersonator := k8sauth.RequireServiceAccount(clientset, internalTrustedServiceAccountNames, config.Loaded.Internal.TokenAudience, namespace)
	requireIntrospector := k8sauth.RequireServiceAccount(clientset, apiTokenIntrospectionServiceAccountNames, config.Loaded.Internal.TokenAudience, namespace)

	internalRouter := mux.NewRouter()
	// Each internal endpoint has its own allow-list; introspection is the
	// only one the introspecting services may reach, everything else stays
	// limited to internalTrustedServiceAccountNames.
	internalRouter.Use(func(next http.Handler) http.Handler {
		impersonator, introspector := requireImpersonator(next), requireIntrospector(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == usertoken.IntrospectPath {
				introspector.ServeHTTP(w, r)
				return
			}
			impersonator.ServeHTTP(w, r)
		})
	})
	internalHumaConfig := huma.DefaultConfig("authentication-internal", "1.0.0")
	internalAPI := humamux.New(internalRouter, internalHumaConfig)
	huma.Post(internalAPI, "/authentication-service/v0/internal/impersonate/{id}", webapp.Impersonate)
	huma.Post(internalAPI, usertoken.IntrospectPath, apiTokenWebapp.Introspect)

	go func() {
		if err := http.ListenAndServe(":8080", telemetry.Router(router)); err != nil {
			logging.Error(err.Error(), context.TODO())
			os.Exit(1)
		}
	}()

	if err := http.ListenAndServe(config.Loaded.Internal.ListenAddr, telemetry.Router(internalRouter)); err != nil {
		logging.Error(err.Error(), context.TODO())
	}
}
