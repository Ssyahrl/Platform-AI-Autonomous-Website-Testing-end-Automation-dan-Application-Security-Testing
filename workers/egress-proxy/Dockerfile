# SENTRIQ Controlled Egress Proxy (E5-T01)
# Pinned immutable Alpine 3.21 digest matching deploy/images.lock.
FROM docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="sentriq-egress-proxy" \
      org.opencontainers.image.description="Controlled HTTP/HTTPS Egress Proxy with SSRF protection, IP-pinning, and Lease Enforcement" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="egress-proxy"

RUN apk add --no-cache ca-certificates \
    && addgroup -g 10001 -S sentriq \
    && adduser -u 10001 -S -D -H -h /nonexistent -s /sbin/nologin -G sentriq sentriq \
    && mkdir -p /run/sentriq/proxy \
    && chown 10001:10001 /run/sentriq/proxy \
    && chmod 0700 /run/sentriq/proxy

COPY --chmod=0555 bin/egress-proxy /usr/local/bin/egress-proxy

USER 10001:10001
WORKDIR /

EXPOSE 3128

ENTRYPOINT ["/usr/local/bin/egress-proxy"]
