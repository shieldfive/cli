FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gosu \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/shieldfive
COPY package.json package-lock.json .npmrc ./
RUN npm ci --omit=dev
COPY src/ ./src/
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/shieldfive-entrypoint
RUN ln -s /opt/shieldfive/src/cli.mjs /usr/local/bin/sf \
    && chmod 755 /opt/shieldfive/src/cli.mjs \
    && install -d -o node -g node -m 700 /home/node/.shieldfive /home/node/.shieldfive/remembered

ENV HOME=/home/node
EXPOSE 8765/tcp
ENTRYPOINT ["/usr/local/bin/shieldfive-entrypoint"]
