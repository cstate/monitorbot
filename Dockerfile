FROM node:22-alpine
RUN apk add --no-cache git openssh-client iputils && mkdir -p /app /data && chown node:node /app /data

# Optional scanners for cState Security. Pinned by version and SHA-256; a hash that does not match fails the build.
# Gitleaks: hashes from the project's gitleaks_8.30.1_checksums.txt (they match the GitHub release digests).
# Opengrep: the project publishes no checksums file. Hashes are the SHA-256 digests that the GitHub release API lists for each asset.
ARG GITLEAKS_VERSION=8.30.1
ARG OPENGREP_VERSION=2.1.0
RUN set -eu; \
    apk add --no-cache --virtual .scanner-fetch curl; \
    case "$(uname -m)" in \
      x86_64)  gitleaks_cpu=x64;   gitleaks_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; opengrep_cpu=x86;     opengrep_sha=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;; \
      aarch64) gitleaks_cpu=arm64; gitleaks_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; opengrep_cpu=aarch64; opengrep_sha=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;; \
      *) echo "No pinned scanner binaries for this CPU: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSL --proto '=https' --tlsv1.2 -o gitleaks.tar.gz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_cpu}.tar.gz"; \
    echo "${gitleaks_sha}  gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf gitleaks.tar.gz gitleaks; \
    install -m 0755 gitleaks /usr/local/bin/gitleaks; \
    curl -fsSL --proto '=https' --tlsv1.2 -o opengrep "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${opengrep_cpu}"; \
    echo "${opengrep_sha}  opengrep" | sha256sum -c -; \
    install -m 0755 opengrep /usr/local/bin/opengrep; \
    rm -f gitleaks gitleaks.tar.gz opengrep; \
    apk del .scanner-fetch; \
    gitleaks version && opengrep --version
ENV MONITORBOT_GITLEAKS=/usr/local/bin/gitleaks MONITORBOT_OPENGREP=/usr/local/bin/opengrep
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
