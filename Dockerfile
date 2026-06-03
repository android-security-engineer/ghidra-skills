FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra

FROM eclipse-temurin:17-jre-jammy

COPY --from=ghidra /ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/opt/ghidra/support:${PATH}"

WORKDIR /app
COPY cli/java/GhidraAiCli.java /app/java/GhidraAiCli.java
COPY cli/bin/ghidra-ai-cli /usr/local/bin/ghidra-ai-cli
RUN chmod +x /usr/local/bin/ghidra-ai-cli

ENTRYPOINT ["ghidra-ai-cli"]
CMD ["--help"]