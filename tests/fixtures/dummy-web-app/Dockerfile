# SENTRIQ Dummy Vulnerable & Multi-Flow Web App Fixture (E6-T01)
# Pinned immutable Alpine 3.21 digest matching local verified image cache (zero network dependencies).
FROM docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="sentriq-dummy-web-app" \
      org.opencontainers.image.description="Self-contained multi-flow dummy web app fixture for SENTRIQ E6 automation and controlled security testing" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="dummy-web-app" \
      sentriq.phase="E6-T01"

RUN addgroup -g 10001 -S sentriq \
    && adduser -u 10001 -S -D -H -h /nonexistent -s /sbin/nologin -G sentriq sentriq

COPY --chmod=0555 bin/dummy-web-app /usr/local/bin/dummy-web-app

USER 10001:10001
WORKDIR /

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/dummy-web-app"]
