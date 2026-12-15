FROM node:22-alpine
RUN apk add --no-cache git openssh-client iputils && mkdir -p /app /data && chown node:node /app /data
WORKDIR /app
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY --chown=node:node api ./api
COPY --chown=node:node config ./config
COPY --chown=node:node deploy ./deploy
COPY --chown=node:node integrations ./integrations
COPY --chown=node:node monitors ./monitors
COPY --chown=node:node monitoring ./monitoring
COPY --chown=node:node response ./response
COPY --chown=node:node security ./security
COPY --chown=node:node imports ./imports
COPY --chown=node:node migrations ./migrations
COPY --chown=node:node workers ./workers
COPY --chown=node:node examples ./examples
COPY --chown=node:node dashboard ./dashboard
COPY --chown=node:node bin ./bin
COPY --chown=node:node setup ./setup
COPY --chown=node:node utils ./utils
COPY --chown=node:node index.js control.js client.js import.js mail.js migrate.js worker.js ./
COPY --chmod=755 entrypoint.sh ./
ENV MONITORBOT_STATE_DIR=/data
USER node
VOLUME ["/data"]
EXPOSE 8081
ENTRYPOINT ["/app/entrypoint.sh"]
