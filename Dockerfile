FROM golang:1.26-bookworm AS gateway
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gate main.go
FROM ghcr.io/lampac-nextgen/lampac@sha256:1d40bef59274c5f9fcdde35e4a7edebde030c40f1120e5560ee62b1f6b5f2794
COPY --from=gateway /gate /usr/local/bin/lampac-gate
EXPOSE 10000
ENTRYPOINT ["/usr/local/bin/lampac-gate"]
