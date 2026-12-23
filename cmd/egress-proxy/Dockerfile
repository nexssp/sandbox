FROM golang:1.27.5-alpine AS build

WORKDIR /src
COPY main.go .
RUN go mod init egress-proxy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/egress-proxy .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/egress-proxy /egress-proxy
USER 65534:65534
ENTRYPOINT ["/egress-proxy"]
