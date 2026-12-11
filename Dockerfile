FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra

FROM eclipse-temurin:17-jre-jammy

COPY --from=ghidra /ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/opt/ghidra/support:${PATH}"

# Install Node.js for the CLI layer
RUN apt-get update && apt-get install -y curl && \
    curl -fsSL https://deb.nodesource.com/setup_18.x | bash - && \
    apt-get install -y nodejs && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the bridge Java sources. All three (GhidraCliBridge, GhidraAiCli, the
# shared CliCommandCore) MUST land in one directory: Ghidra's default-package
# cross-file `import` requires every collaborating source under the same
# -scriptPath. The TS layer resolves this dir as <dist>/../bridge, i.e.
# /app/cli/bridge, so copy it there.
COPY cli/bridge/ /app/cli/bridge/

# Copy and build CLI TypeScript layer
COPY cli/package.json cli/package-lock.json cli/tsconfig.json /app/cli/
COPY cli/src/ /app/cli/src/
WORKDIR /app/cli
RUN npm install && npm run build
RUN npm link

WORKDIR /app

ENTRYPOINT ["ghidra-ai-cli"]
CMD ["--help"]
