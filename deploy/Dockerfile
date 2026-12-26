# The hosted demo: the proxy plus the one server it fronts.
#
#   docker build -t mcp-guardrails .
#   docker build -f deploy/Dockerfile -t mcp-guardrails-demo .
#
# The first command builds the proxy from the repository's Dockerfile. To use a
# published proxy instead, name it by digest: --build-arg PROXY_IMAGE=<name>@sha256:<digest>
ARG PROXY_IMAGE=mcp-guardrails
FROM ${PROXY_IMAGE} AS proxy

# node:24-bookworm-slim, pinned by digest like the base images of ../Dockerfile.
FROM node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

# The slim image has neither. Without them the proxy cannot make the HTTPS
# request that fetches the sign-in keys.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libssl3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/demo
COPY deploy/package.json deploy/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

COPY --from=proxy /usr/local/bin/mcp-guardrails /usr/local/bin/libe_sqlite3.so /usr/local/bin/
# Owned by root, so the server cannot change them even if the policy let it.
COPY deploy/demo-files/ /srv/demo/
COPY deploy/policy.yaml deploy/servers.yaml /etc/guardrails/

ENV GUARDRAILS_POLICY=/etc/guardrails/policy.yaml \
    GUARDRAILS_SERVERS=/etc/guardrails/servers.yaml \
    GUARDRAILS_BUDGET_DB=/data/budget.db \
    GUARDRAILS_BUDGET_STORAGE=network \
    GUARDRAILS_PINS=/data/pins.json
RUN mkdir /data && chown node:node /data

COPY --chmod=755 scripts/demo-entrypoint.sh /usr/local/bin/demo-entrypoint

USER 1000
EXPOSE 8080
ENTRYPOINT ["demo-entrypoint"]
CMD ["--transport", "http", "--bind", "0.0.0.0", "--port", "8080"]
