# Stage 1: gosu ne navi Go version thi build karo
FROM golang:1.26-alpine AS gosu-build
RUN CGO_ENABLED=0 go install -ldflags="-s -w" github.com/tianon/gosu@latest

# Stage 2: Postgres image
FROM postgres:16-alpine

# 14 Alpine CVE (busybox, openssl, libxml2) fix
RUN apk upgrade --no-cache

# Juno gosu hatavi navo mukvo (26 Go CVE fix)
COPY --from=gosu-build /go/bin/gosu /usr/local/bin/gosu 