# SENTRIQ Hardened Nuclei Passive Security Worker (E7-T03)
# Pinned immutable base digest matching deploy/images.lock.
FROM docker.io/projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb

LABEL org.opencontainers.image.title="sentriq-security-nuclei" \
      org.opencontainers.image.description="Hardened passive-only Nuclei worker with SHA-256-pinned SAFE_PASSIVE templates" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="security-nuclei"

# Provision deterministic UID/GID 10001:10001 matching SENTRIQ read-only rootfs runtime policy.
RUN addgroup -g 10001 -S sentriq \
    && adduser -u 10001 -S -D -H -h /tmp -s /sbin/nologin -G sentriq sentriq \
    && mkdir -p /opt/sentriq/templates /opt/sentriq/templates-safe-active /work/out /work/secrets \
    && chown root:sentriq /work /work/out /work/secrets \
    && chmod 0555 /work /opt/sentriq /opt/sentriq/templates /opt/sentriq/templates-safe-active \
    && chmod 0750 /work/out /work/secrets

COPY --chmod=0555 bin/nuclei-worker /opt/sentriq/nuclei-worker
COPY --chmod=0444 templates/ /opt/sentriq/templates/
COPY --chmod=0444 templates-safe-active/ /opt/sentriq/templates-safe-active/

ENV HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache

USER 10001:10001
WORKDIR /work

ENTRYPOINT []
CMD ["/opt/sentriq/nuclei-worker", "--spec", "/work/spec.json"]
