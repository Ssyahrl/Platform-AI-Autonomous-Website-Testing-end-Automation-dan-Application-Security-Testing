# SENTRIQ Playwright Automation & Exploration Worker (E6-T02-B2)
# Base Playwright image pinned to immutable manifest digest verified in deploy/images.lock.
FROM mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5 AS builder

ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    NODE_OPTIONS=--dns-result-order=ipv4first

WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --no-audit --no-fund --fetch-retries=5 --fetch-timeout=60000
COPY src ./src
RUN npm run build && npm prune --omit=dev

# Production runtime image inherits preinstalled /ms-playwright Chromium & Node.js LTS/v26 from the same pinned digest.
FROM mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5

LABEL org.opencontainers.image.title="sentriq-automation-playwright" \
      org.opencontainers.image.description="Hardened non-root Playwright worker runtime for SENTRIQ" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="automation-playwright"

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    NODE_ENV=production \
    HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache

# Provision deterministic UID/GID 10001:10001 compatible with SENTRIQ read-only rootfs runtime policy.
RUN groupadd --gid 10001 sentriq \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin sentriq \
    && mkdir -p /work/control /work/out /work/secrets /app \
    && chown root:sentriq /work /work/control /work/out /work/secrets \
    && chmod 0555 /work /work/control \
    && chmod 0750 /work/out /work/secrets \
    && chmod -R a+rX /ms-playwright

WORKDIR /app
COPY --from=builder --chown=root:10001 /app/package.json /app/package-lock.json ./
COPY --from=builder --chown=root:10001 /app/node_modules ./node_modules
COPY --from=builder --chown=root:10001 /app/dist ./dist
RUN chmod -R a+rX /app

USER 10001:10001
WORKDIR /work

CMD ["node", "/app/dist/index.js", "--spec", "/work/spec.json"]
