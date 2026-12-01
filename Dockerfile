FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/crowdsec-ui .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 crowdsecui && \
    adduser -S -u 10001 -G crowdsecui crowdsecui && \
    mkdir -p /app && chown -R crowdsecui:crowdsecui /app
WORKDIR /app
COPY --from=builder /out/crowdsec-ui /usr/local/bin/crowdsec-ui
USER 10001:10001
EXPOSE 8088
ENTRYPOINT ["/usr/local/bin/crowdsec-ui"]
