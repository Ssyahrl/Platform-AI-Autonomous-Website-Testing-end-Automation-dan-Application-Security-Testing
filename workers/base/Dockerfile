# SENTRIQ Minimal Non-Root Worker Base Image (E5-T02-A Foundation)
# Pinned immutable Alpine 3.21 digest verified against local pull.
FROM docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="sentriq-worker-base" \
      org.opencontainers.image.description="Minimal hardened non-root worker runtime foundation for SENTRIQ" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.worker.foundation="true"

# Create deterministic unprivileged user/group (10001:10001) and immutable work layout.
RUN addgroup -g 10001 -S sentriq \
    && adduser -u 10001 -S -D -H -h /work -s /sbin/nologin -G sentriq sentriq \
    && mkdir -p /work /work/out /work/secrets \
    && chown -R 10001:10001 /work \
    && chmod 0555 /work \
    && chmod 0750 /work/out /work/secrets

COPY --chmod=0555 entrypoint.sh /usr/local/bin/sentriq-entrypoint
COPY --chmod=0555 healthcheck.sh /usr/local/bin/sentriq-healthcheck

USER 10001:10001
WORKDIR /work

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=2 \
  CMD ["/usr/local/bin/sentriq-healthcheck"]

ENTRYPOINT ["/usr/local/bin/sentriq-entrypoint"]
