'use strict';

/**
 * Tiny in-memory sliding-window rate limiter.
 * Good enough for a single-machine Fly.io deployment.
 */
function createRateLimiter({ now = () => Date.now() } = {}) {
  const buckets = new Map();
  let lastSweep = 0;

  function sweep(nowMs) {
    for (const [key, stamps] of buckets) {
      const last = stamps[stamps.length - 1] || 0;
      if (nowMs - last > 60 * 60 * 1000) buckets.delete(key);
    }
  }

  function check(key, limit, windowMs) {
    const nowMs = now();
    if (nowMs - lastSweep > 60 * 1000) {
      sweep(nowMs);
      lastSweep = nowMs;
    }
    let stamps = buckets.get(key);
    if (!stamps) {
      stamps = [];
      buckets.set(key, stamps);
    }
    const cutoff = nowMs - windowMs;
    let drop = 0;
    while (drop < stamps.length && stamps[drop] <= cutoff) drop += 1;
    if (drop > 0) stamps.splice(0, drop);

    if (stamps.length >= limit) {
      const resetAt = stamps[0] + windowMs;
      return {
        allowed: false,
        limit,
        remaining: 0,
        resetAt,
        retryAfterSec: Math.max(1, Math.ceil((resetAt - nowMs) / 1000)),
      };
    }
    stamps.push(nowMs);
    return {
      allowed: true,
      limit,
      remaining: limit - stamps.length,
      resetAt: nowMs + windowMs,
      retryAfterSec: 0,
    };
  }

  function reset() {
    buckets.clear();
  }

  return { check, reset, _buckets: buckets };
}

module.exports = { createRateLimiter };
