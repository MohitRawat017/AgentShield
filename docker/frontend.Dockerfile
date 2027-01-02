# Frontend image. The build context is the repository root.

FROM node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder

ENV NEXT_TELEMETRY_DISABLED=1

WORKDIR /app

RUN npm install -g pnpm@12.18.0

# Dependencies first, so source edits reuse this layer.
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY frontend/ ./

# The URL the browser uses to reach the API, so not a Compose service name.
# The build writes it into the client bundle and the Content-Security-Policy.
# Changing it requires a rebuild.
ARG NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN=http://localhost:8000
ENV NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN=$NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN
RUN pnpm build

# public/ is optional. Adding it here keeps the runtime COPY lines unconditional.
RUN if [ -d public ]; then cp -R public .next/standalone/public; fi


FROM node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runtime

ENV HOSTNAME=0.0.0.0 \
    NEXT_TELEMETRY_DISABLED=1 \
    NODE_ENV=production \
    PORT=3000

WORKDIR /app

COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static

USER node

EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

CMD ["node", "server.js"]
