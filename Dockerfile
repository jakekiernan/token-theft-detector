# syntax=docker/dockerfile:1
FROM golang:1.27.5-alpine3.25 AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ttd ./cmd/ttd \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ssf-receiver ./cmd/ssf-receiver

FROM alpine:3.25.1
RUN adduser -D -H -u 65532 detector
COPY --from=build /out/ttd /usr/local/bin/ttd
COPY --from=build /out/ssf-receiver /usr/local/bin/ssf-receiver
USER detector
ENTRYPOINT ["ttd"]
