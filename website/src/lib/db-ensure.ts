// ── ScamTracer · Runtime schema bootstrap ───────────────────────────
// Prisma's CLI cannot push a schema to libsql:// URLs (db-push-remote.ts
// bridges that gap offline), which left every fresh Turso database
// serving "no such table" errors until the script was run by hand.
// This module closes that gap at runtime:
//
//   ensureSchema() — idempotent CREATE TABLE IF NOT EXISTS / CREATE
//   INDEX IF NOT EXISTS statements matching prisma/schema.prisma
//   exactly (generated with `prisma migrate diff --from-empty`).
//
// The promise is memoized per process: the first DB-touching request
// on a cold instance pays ~9 tiny DDL round-trips once, every later
// caller awaits an already-resolved promise. A failure clears the
// memo so the next request retries — the bootstrap can never wedge
// the app into a permanently broken state. All statements are
// IF NOT EXISTS, so running against an already-pushed database (local
// SQLite or Turso) is a harmless no-op.
//
// Nothing here logs the connection URL or token.

import { db } from "@/lib/db";

// Generated from prisma/schema.prisma (prisma migrate diff
// --from-empty --to-schema-datamodel prisma/schema.prisma --script),
// then made idempotent. Keep in sync with the schema.
const DDL: string[] = [
  `CREATE TABLE IF NOT EXISTS "ScanCase" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "token" TEXT NOT NULL,
    "channel" TEXT NOT NULL DEFAULT 'web',
    "inputType" TEXT NOT NULL,
    "inputPreview" TEXT NOT NULL,
    "verdict" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "confidence" TEXT NOT NULL,
    "summary" TEXT NOT NULL,
    "noxLine" TEXT NOT NULL,
    "recommendedAction" TEXT NOT NULL,
    "findingsJson" TEXT NOT NULL,
    "indicatorsJson" TEXT NOT NULL,
    "checksJson" TEXT NOT NULL,
    "riskScore" INTEGER NOT NULL DEFAULT 0,
    "categoriesJson" TEXT NOT NULL DEFAULT '[]',
    "databasesJson" TEXT NOT NULL DEFAULT '[]',
    "aiJson" TEXT,
    "fileJson" TEXT,
    "engineVersion" TEXT NOT NULL DEFAULT 'scamtracer-2.1',
    "durationMs" INTEGER NOT NULL DEFAULT 0,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "ScanCase_token_key" ON "ScanCase"("token")`,
  `CREATE INDEX IF NOT EXISTS "ScanCase_createdAt_idx" ON "ScanCase"("createdAt")`,
  `CREATE TABLE IF NOT EXISTS "ThreatFeed" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "slug" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'mirror',
    "records" INTEGER NOT NULL DEFAULT 0,
    "seededAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "ThreatFeed_slug_key" ON "ThreatFeed"("slug")`,
  `CREATE TABLE IF NOT EXISTS "IntelIndicator" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "feedSlug" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "notes" TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS "IntelIndicator_type_value_idx" ON "IntelIndicator"("type", "value")`,
  `CREATE INDEX IF NOT EXISTS "IntelIndicator_feedSlug_idx" ON "IntelIndicator"("feedSlug")`,
  `CREATE TABLE IF NOT EXISTS "CaseSession" (
    "senderId" TEXT NOT NULL PRIMARY KEY,
    "token" TEXT,
    "lang" TEXT NOT NULL DEFAULT 'en',
    "reset" BOOLEAN NOT NULL DEFAULT false,
    "lastActive" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
];

let schemaPromise: Promise<void> | null = null;
let loggedOnce = false;

/**
 * Make sure every table/index the engine touches exists. Memoized per
 * process; retries after a failure so a transient Turso hiccup during
 * a cold start cannot permanently break the instance.
 */
export function ensureSchema(): Promise<void> {
  if (!schemaPromise) {
    schemaPromise = doEnsure().catch((e) => {
      schemaPromise = null; // allow a retry on the next request
      throw e;
    });
  }
  return schemaPromise;
}

async function doEnsure(): Promise<void> {
  // Fast path: all expected tables already present (typical for a
  // database pushed with db:push / db:push:remote) — a single query,
  // zero DDL round-trips.
  const present = await tablePresence();
  if (present) return;

  for (const stmt of DDL) {
    await db.$executeRawUnsafe(stmt);
  }
  if (!loggedOnce) {
    loggedOnce = true;
    console.log("[db] runtime schema bootstrap applied (tables ensured)");
  }
}

/** True when every expected table exists; false (never throws) otherwise. */
async function tablePresence(): Promise<boolean> {
  try {
    const names = ["ScanCase", "ThreatFeed", "IntelIndicator", "CaseSession"];
    const rows = (await db.$queryRawUnsafe(
      `SELECT name FROM sqlite_master WHERE type='table' AND name IN (${names
        .map((n) => `'${n}'`)
        .join(",")})`,
    )) as unknown;
    const list: string[] = Array.isArray(rows)
      ? rows
          .map((r) =>
            r && typeof r === "object" && "name" in (r as Record<string, unknown>)
              ? String((r as Record<string, unknown>).name)
              : "",
          )
          .filter(Boolean)
      : [];
    return names.every((n) => list.includes(n));
  } catch {
    return false; // presence check failed → run the DDL to be safe
  }
}
