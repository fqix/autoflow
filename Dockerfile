# autoflow in a container: the binary plus what flows most often start (a shell and ssh).
#
#   docker build -t autoflow --build-arg VERSION=$(git describe --tags --always) .
#   docker run --rm -v "$PWD/flows":/config:ro autoflow run <flow>
#
# The build stage runs on the build machine and cross-compiles (the code is cgo-free), so
# `docker buildx build --platform linux/amd64,linux/arm64` needs no emulation for it.
# Keep the Go version in step with go.mod (it is also in .github/workflows/ci.yml).
FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
# Where the build cannot reach proxy.golang.org: --build-arg GOPROXY=direct, or a mirror.
# Empty means Go's default.
ARG GOPROXY
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
	-ldflags "-s -w -X main.version=$VERSION" -o /out/autoflow ./cmd/autoflow

FROM debian:trixie-slim
# A shell for string-form commands, ssh for the flows that log in through it, and CA
# certificates for anything a step fetches over TLS. Browser steps (Chromium) and the OS
# secret store are not here: in a container, take secrets from env / command sources and
# TOTP codes from a totp source. The image runs as uid 10001, so whatever is mounted into
# it has to be readable by that user.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates openssh-client \
	&& rm -rf /var/lib/apt/lists/* \
	&& useradd --create-home --uid 10001 --shell /bin/sh autoflow \
	&& mkdir /config \
	&& chown autoflow:autoflow /config
COPY --from=build /out/autoflow /usr/local/bin/autoflow
COPY LICENSE /usr/share/doc/autoflow/LICENSE
USER autoflow
WORKDIR /home/autoflow
# Mount a config file or directory here, or point AUTOFLOW_CONFIG somewhere else.
ENV AUTOFLOW_CONFIG=/config
LABEL org.opencontainers.image.title="autoflow" \
	org.opencontainers.image.description="Config-driven terminal automation" \
	org.opencontainers.image.source="https://github.com/fqix/autoflow" \
	org.opencontainers.image.licenses="MIT"
ENTRYPOINT ["autoflow"]
CMD ["help"]
