FROM node:22-bookworm-slim

WORKDIR /opt/shieldfive
COPY package.json package-lock.json .npmrc ./
RUN npm ci --omit=dev
COPY src/ ./src/
RUN mkdir -p /home/node/.shieldfive/remembered \
    && chown -R node:node /home/node/.shieldfive \
    && chmod 700 /home/node/.shieldfive /home/node/.shieldfive/remembered

USER node
ENV HOME=/home/node
EXPOSE 8765/tcp
ENTRYPOINT ["node", "/opt/shieldfive/src/cli.mjs"]
CMD ["serve", "webdav", "--bind=0.0.0.0", "--port=8765", "--read-only"]
