# CaptchaGate — zero-dependency Node.js 22 service with SQLite.
# Uses the built-in node:sqlite module, so there is no npm install step.

FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app

COPY package.json ./
COPY src ./src

# The Fly.io volume is mounted at /data; make it writable for the non-root user.
RUN mkdir -p /data && chown -R node:node /app /data

USER node

EXPOSE 8080

CMD ["node", "src/server.js"]
