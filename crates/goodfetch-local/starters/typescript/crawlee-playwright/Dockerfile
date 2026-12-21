FROM node:26-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && npx --no-install playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* \
    && chown -R node:node /app /ms-playwright

COPY --chown=node:node goodfetch-cloud.toml input.sample.json tsconfig.json ./
COPY --chown=node:node src ./src

USER node

CMD ["node", "src/main.ts"]
