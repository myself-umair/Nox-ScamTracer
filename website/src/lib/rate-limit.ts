// ── ScamTracer · in-memory sliding-window rate limiter ──────────────
// Shared by the public API routes. Process-local (per serverless
// instance) — a best-effort brake against abuse of the expensive
// engine/AI paths, not a distributed quota. Expired entries are swept
// periodically so the map can never grow unbounded.

interface Bucket {
  count: number;
  reset: number;
}

const CLEANUP_EVERY_MS = 5 * 60_000;
let lastSweep = Date.now();

const buckets = new Map<string, Bucket>();

function sweep(now: number): void {
  if (now - lastSweep < CLEANUP_EVERY_MS) return;
  lastSweep = now;
  for (const [key, bucket] of buckets) {
    if (bucket.reset <= now) buckets.delete(key);
  }
}

export interface RateResult {
  limited: boolean;
  remaining: number;
  resetInMs: number;
}

/** Fixed-window limiter. `limit` requests per `windowMs` per `key`. */
export function rateLimit(key: string, limit: number, windowMs: number): RateResult {
  const now = Date.now();
  sweep(now);

  const bucket = buckets.get(key);
  if (!bucket || now > bucket.reset) {
    buckets.set(key, { count: 1, reset: now + windowMs });
    return { limited: false, remaining: limit - 1, resetInMs: windowMs };
  }

  bucket.count += 1;
  const resetInMs = Math.max(0, bucket.reset - now);
  if (bucket.count > limit) {
    return { limited: true, remaining: 0, resetInMs };
  }
  return { limited: false, remaining: limit - bucket.count, resetInMs };
}

/** Best-effort client IP from proxy headers (Vercel sets these). */
export function clientIp(
  forwardedFor: string | null,
  realIp: string | null,
): string {
  const first = forwardedFor?.split(",")[0]?.trim();
  return first || realIp || "unknown";
}

/**
 * Normalize a caller-supplied sender identity (F05): trim, cap the
 * length, and restrict to a safe charset so session keys can never be
 * forged into collisions or garbage keys. Invalid input falls back to
 * the caller's IP-derived identity.
 */
export function sanitizeSender(sender: string | undefined | null, ip: string): string {
  const raw = (sender ?? "").trim();
  if (!raw) return `ip:${ip}`;
  const safe = raw.replace(/[^A-Za-z0-9:@._-]/g, "").slice(0, 64);
  return safe.length >= 3 ? safe : `ip:${ip}`;
}

/** 429 response body for the engine's shape. */
export function tooManyMessage(): string {
  return "Too many investigations in a row. Please wait a minute, then try again.";
}
