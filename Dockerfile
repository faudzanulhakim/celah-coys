# CELAH mandiri — multi-stage. Image akhir berisi bundle server, client
# hasil build, runtime Bun, dan Chromium sistem untuk render headless
# opsional (CELAH_RENDER). Chromium menambah ukuran image secara
# signifikan (ratusan MB); matikan render dengan CELAH_RENDER=0 bila
# tidak dibutuhkan — deteksi SPA jatuh ke analisis bundle JS.
FROM oven/bun:1.4.4-slim AS deps
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
RUN bun install --frozen-lockfile

FROM oven/bun:1.4.4-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN bun run build

FROM oven/bun:1.4.4-slim AS runtime
WORKDIR /app
RUN apt-get update \
  && apt-get install -y --no-install-recommends chromium ca-certificates fonts-dejavu-core \
  && rm -rf /var/lib/apt/lists/*
ENV NODE_ENV=production \
    PORT=3000 \
    HOST=0.0.0.0 \
    DATA_DIR=/data \
    CELAH_RENDER=1 \
    CELAH_CHROMIUM_PATH=/usr/bin/chromium
COPY --from=build /app/dist ./dist
RUN mkdir -p /data && chown -R bun:bun /data /app
USER bun
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["bun", "./dist/server.js"]
