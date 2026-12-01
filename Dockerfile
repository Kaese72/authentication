# syntax=docker/dockerfile:1
# Build
FROM --platform=$BUILDPLATFORM docker.io/golang:1.26-alpine AS builder
ARG TARGETOS TARGETARCH
WORKDIR /workspace
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o authentication-api

FROM alpine:latest
WORKDIR /root/
COPY --from=builder /workspace/authentication-api ./
EXPOSE 8080
CMD ["./authentication-api"]
