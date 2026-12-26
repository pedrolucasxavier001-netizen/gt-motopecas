FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY painel-adm/package.json painel-adm/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY painel-adm/server.mjs painel-adm/db.mjs painel-adm/security.mjs painel-adm/mail.mjs painel-adm/migrate.mjs ./
COPY site ./public
EXPOSE 3000
CMD ["node", "server.mjs"]
