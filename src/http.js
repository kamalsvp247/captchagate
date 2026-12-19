'use strict';

class HttpError extends Error {
  constructor(status, code, message, headers = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (!name || Object.prototype.hasOwnProperty.call(out, name)) continue;
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

function serializeCookie(name, value, options = {}) {
  const {
    maxAge,
    path = '/',
    httpOnly = true,
    secure = false,
    sameSite = 'Lax',
  } = options;
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, `SameSite=${sameSite}`];
  if (typeof maxAge === 'number') parts.push(`Max-Age=${Math.floor(maxAge)}`);
  if (httpOnly) parts.push('HttpOnly');
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

function getClientIp(req) {
  const flyIp = req.headers['fly-client-ip'];
  if (flyIp) return String(flyIp).split(',')[0].trim();
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket?.remoteAddress || '0.0.0.0';
}

function isSecureRequest(req, baseUrl) {
  if (String(baseUrl || '').startsWith('https://')) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return proto === 'https';
}

function readRawBody(req, limit = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > limit) {
        done = true;
        reject(new HttpError(413, 'payload_too_large', 'Request body is too large'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (done) return;
      done = true;
      reject(err);
    });
  });
}

async function readJson(req, limit = 65536) {
  const raw = await readRawBody(req, limit);
  if (raw.length === 0) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HttpError(400, 'invalid_json', 'Request body must be a JSON object');
  }
  return parsed;
}

function sendJson(res, status, data, headers = {}) {
  if (res.headersSent) return;
  const body = Buffer.from(JSON.stringify(data));
  const reqMethod = res.req?.method;
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(reqMethod === 'HEAD' ? undefined : body);
}

function sendBuffer(res, status, body, headers = {}) {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Length': body.length, ...headers });
  res.end(res.req?.method === 'HEAD' ? undefined : body);
}

function redirect(res, location, status = 302) {
  if (res.headersSent) return;
  res.writeHead(status, { Location: location, 'Cache-Control': 'no-store', 'Content-Length': 0 });
  res.end();
}

function createRouter() {
  const routes = [];

  function add(method, pattern, handler) {
    const keys = [];
    const source = `^${pattern.replace(/:[A-Za-z0-9_]+/g, (match) => {
      keys.push(match.slice(1));
      return '([^/]+)';
    })}$`;
    routes.push({ method, regex: new RegExp(source), keys, handler });
  }

  function match(method, pathname) {
    let pathMatched = false;
    for (const route of routes) {
      const m = route.regex.exec(pathname);
      if (!m) continue;
      pathMatched = true;
      if (route.method === method || (method === 'HEAD' && route.method === 'GET')) {
        const params = {};
        route.keys.forEach((key, index) => {
          try {
            params[key] = decodeURIComponent(m[index + 1]);
          } catch {
            params[key] = m[index + 1];
          }
        });
        return { route, params, pathMatched: true };
      }
    }
    return { route: null, params: null, pathMatched };
  }

  return {
    add,
    match,
    get: (pattern, handler) => add('GET', pattern, handler),
    post: (pattern, handler) => add('POST', pattern, handler),
    put: (pattern, handler) => add('PUT', pattern, handler),
    del: (pattern, handler) => add('DELETE', pattern, handler),
  };
}

module.exports = {
  HttpError,
  parseCookies,
  serializeCookie,
  getClientIp,
  isSecureRequest,
  readRawBody,
  readJson,
  sendJson,
  sendBuffer,
  redirect,
  createRouter,
};
