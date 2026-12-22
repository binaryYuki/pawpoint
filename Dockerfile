# Front-end stage — compiles the dashboard (web/) into web/dist, which the Go
# build below embeds into the server binary.
FROM --platform=$BUILDPLATFORM node:25-alpine AS web

WORKDIR /src/web
RUN corepack enable

COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY web/ ./
# The stylesheet also covers the server-rendered sign-in page, so Tailwind
# has to see its classes.
COPY templates/login.tmpl /src/templates/login.tmpl
RUN pnpm build

# Build stage — builds natively for TARGETPLATFORM. CGO is enabled so the
# SQLite driver (mattn/go-sqlite3) can compile; CI uses native per-arch
# runners, so no cross-toolchain or QEMU is required.
FROM golang:1.27-alpine AS builder

ENV GOPROXY="https://proxy.golang.org"
ENV CGO_ENABLED=1

RUN apk add --no-cache gcc musl-dev

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN go build -ldflags="-s -w" -o /server .
RUN go build -ldflags="-s -w" -o /migrate ./cmd/migrate

# Final stage
FROM alpine:3.25

LABEL org.opencontainers.image.source=https://github.com/icco/reportd
LABEL org.opencontainers.image.description="A service for receiving CSP reports and others."
LABEL org.opencontainers.image.licenses=MIT

RUN apk upgrade --no-cache ca-certificates ca-certificates-bundle && apk add --no-cache ca-certificates tzdata
RUN adduser -S -u 1001 app

WORKDIR /app
COPY --from=builder --chown=app /server .
COPY --from=builder --chown=app /migrate .

USER app

ENV NAT_ENV="production"
EXPOSE 8080

ENTRYPOINT ["/app/server"]
