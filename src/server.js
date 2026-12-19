'use strict';

const http = require('node:http');
const { createApp } = require('./app');
const { loadConfig } = require('./config');

const config = loadConfig();
if (config.usingDevSecret) {
  console.warn('[warn] APP_SECRET is not set — using an insecure development secret.');
}
if (!config.billingEnabled) {
  console.log('[info] Stripe billing is not configured — running without paid checkout.');
}

const app = createApp({ config });
const server = http.createServer(app.handler);

server.listen(config.port, config.host, () => {
  console.log(`CaptchaGate listening on http://${config.host}:${config.port} (public: ${config.baseUrl})`);
});

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[info] ${signal} received — shutting down gracefully`);
  server.close(() => {
    app.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
