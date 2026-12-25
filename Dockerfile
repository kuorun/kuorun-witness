FROM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=unversioned
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X kuo.run/witness/internal/version.release=$VERSION" -o /kuorun ./cmd/kuorun

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /kuorun /kuorun
COPY LICENSE LICENSE.transparency-dev NOTICE THIRD_PARTY_LICENSES /licenses/
USER 65532:65532
ENV LISTEN=0.0.0.0:8080
# Liveness only. Maintenance and temporary faults must not restart the writer.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/kuorun", "probe", "livez"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/kuorun"]
CMD ["serve","/data"]
