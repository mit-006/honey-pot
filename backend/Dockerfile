# ---- Stage 1: dependencies install ----
FROM node:22-alpine AS deps
WORKDIR /app
COPY backend/package*.json ./
RUN npm ci --omit=dev

# ---- Stage 2: final runtime image ----
FROM node:22-alpine

# patch OS packages (busybox, ssl_client) in the FINAL image
RUN apk upgrade --no-cache

WORKDIR /app
ENV NODE_ENV=production

COPY --from=deps /app/node_modules ./node_modules
COPY backend/ ./backend/
COPY database/ ./database/

# npm/npx runtime ma jaruri nathi; bundled vulnerable packages sathe kadhi nakho
RUN rm -rf /usr/local/lib/node_modules/npm \
           /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm \
           /usr/local/bin/npx \
           /usr/local/bin/corepack

WORKDIR /app/backend
USER node
EXPOSE 3000

CMD ["node", "src/index.js"]