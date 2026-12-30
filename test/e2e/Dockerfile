FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /nimbus ./cmd/nimbus

FROM alpine:3.21
RUN apk add --no-cache iputils iptables nftables curl
COPY --from=build /nimbus /usr/local/bin/nimbus
COPY test/e2e/entry.sh test/e2e/router.sh /usr/local/bin/
ENTRYPOINT ["entry.sh"]
