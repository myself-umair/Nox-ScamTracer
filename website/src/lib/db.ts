import { PrismaClient } from "@prisma/client";
import { PrismaLibSQL } from "@prisma/adapter-libsql";
import type { Config as LibsqlConfig } from "@libsql/client";

const globalForPrisma = globalThis as unknown as {
  prisma: PrismaClient | undefined;
};

// ── Storage strategy ────────────────────────────────────────────────
// A local SQLite file cannot persist on Vercel's serverless functions
// (ephemeral, effectively read-only containers), which broke the
// dashboard, PDF reports and WhatsApp follow-ups in production. When
// the database URL points at a remote libSQL server (Turso — free
// tier, SQLite-compatible), the libSQL driver adapter is used: pure
// JS + @libsql/client at runtime, no Prisma query engine needed, and
// full read/write persistence across serverless instances.
//
// Env-var resolution (first hit wins):
//   URL   → DATABASE_URL  or TURSO_DATABASE_URL   (the Turso↔Vercel
//           Marketplace integration injects the TURSO_* names)
//   token → DATABASE_AUTH_TOKEN or TURSO_AUTH_TOKEN, or an authToken
//           query parameter already embedded in the URL itself
//
// Local development (file: URL) keeps the classic SQLite client —
// zero behavior change for `bun run dev` and `prisma db push`.

const REMOTE_URL_RE = /^(libsql|wss?|https?):\/\//i;

export type DatabaseMode = "turso" | "sqlite-local" | "unconfigured";

// ── internal resolution ─────────────────────────────────────────────
interface DbConfig {
  mode: DatabaseMode;
  url: string;
  authToken?: string;
}

function embeddedAuthToken(url: string): string | null {
  try {
    const u = new URL(url);
    return u.searchParams.get("authToken") ?? u.searchParams.get("auth_token");
  } catch {
    return null;
  }
}

function stripAuthToken(url: string): string {
  try {
    const u = new URL(url);
    if (u.searchParams.has("authToken") || u.searchParams.has("auth_token")) {
      u.searchParams.delete("authToken");
      u.searchParams.delete("auth_token");
      return u.toString();
    }
    return url;
  } catch {
    return url;
  }
}

function resolveDbConfig(): DbConfig {
  const primary = process.env.DATABASE_URL?.trim();
  const turso = process.env.TURSO_DATABASE_URL?.trim(); // Vercel Marketplace integration name
  const raw = primary || turso || "";

  if (!raw) return { mode: "unconfigured", url: "" };
  if (!REMOTE_URL_RE.test(raw)) return { mode: "sqlite-local", url: raw };

  // Token precedence: explicit env var → authToken embedded in the URL.
  const authToken =
    process.env.DATABASE_AUTH_TOKEN?.trim() ||
    process.env.TURSO_AUTH_TOKEN?.trim() ||
    embeddedAuthToken(raw) ||
    undefined;

  return { mode: "turso", url: stripAuthToken(raw), authToken };
}

// ── public status introspection (consumed by GET /api/status) ────────
// Never exposes the auth token itself — only that one exists.
export interface DatabaseInfo {
  mode: DatabaseMode;
  /** which env var supplied the URL */
  source: "DATABASE_URL" | "TURSO_DATABASE_URL" | "none";
  /** remote host (token-free, safe to display) — null for local/unconfigured */
  host: string | null;
  /** a usable auth token was found */
  hasAuthToken: boolean;
}

export function databaseInfo(): DatabaseInfo {
  const cfg = resolveDbConfig();
  const source: DatabaseInfo["source"] =
    cfg.mode === "unconfigured"
      ? "none"
      : process.env.DATABASE_URL?.trim()
        ? "DATABASE_URL"
        : "TURSO_DATABASE_URL";

  let host: string | null = null;
  if (cfg.mode === "turso") {
    try {
      host = new URL(cfg.url).host;
    } catch {
      host = null;
    }
  }

  return { mode: cfg.mode, source, host, hasAuthToken: Boolean(cfg.authToken) };
}

function createPrismaClient(): PrismaClient {
  const log: ("query" | "error")[] =
    process.env.NODE_ENV === "production" ? ["error"] : ["query", "error"];

  const cfg = resolveDbConfig();

  if (cfg.mode === "turso") {
    const config: LibsqlConfig = { url: cfg.url };
    if (cfg.authToken) config.authToken = cfg.authToken;
    // Driver adapter → pure-JS remote libSQL client. Prisma never consults
    // the schema's datasource URL on this path, so the connection works
    // even when DATABASE_URL itself is unset (TURSO_* vars only) — this is
    // exactly how the Vercel Marketplace integration injects credentials.
    return new PrismaClient({ adapter: new PrismaLibSQL(config), log });
  }

  // sqlite-local / unconfigured → classic SQLite client (schema env URL).
  // When unconfigured the first query fails with a clear Prisma error that
  // /api/status catches and displays — the app never crashes at import time.
  return new PrismaClient({ log });
}

// Query logging in development only — never leak query volume (or the
// values they carry) into production logs.
export const db = globalForPrisma.prisma ?? createPrismaClient();

if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = db;
