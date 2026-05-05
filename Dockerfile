FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra

FROM node:20-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghidra /ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/opt/ghidra/support:${PATH}"

WORKDIR /app
COPY cli/package.json cli/package-lock.json* ./
RUN npm ci --production
COPY cli/ ./
RUN npm run build

ENTRYPOINT ["node", "dist/index.js"]
CMD ["--help"]
