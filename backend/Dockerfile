# ---- Stage 1: dependencies install ----
FROM node:22-alpine AS deps
RUN apk upgrade --no-cache
WORKDIR /app
COPY backend/package*.json ./
RUN npm ci --omit=dev

# ---- Stage 2: final runtime image ----
FROM node:22-alpine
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