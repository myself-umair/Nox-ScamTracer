// ── ScamTracer · Apply the Prisma schema to a remote libSQL/Turso DB ──
//
// Prisma 6's CLI can't push to libsql:// URLs (the datasource provider
// stays "sqlite"), so this script bridges the gap:
//   1. generate the DDL offline with `prisma migrate diff`
//   2. make it idempotent (IF NOT EXISTS — safe to re-run)
//   3. execute it against the remote database via @libsql/client
//
// Usage:
//   DATABASE_URL="libsql://your-db-your-org.turso.io" \
//   DATABASE_AUTH_TOKEN="eyJ…" \
//   bun run db:push:remote
//
// The Turso↔Vercel Marketplace integration names also work:
//   TURSO_DATABASE_URL="libsql://…" TURSO_AUTH_TOKEN="eyJ…" bun run db:push:remote
//
// Get both values from the Vercel Marketplace storage page (.env tab),
// or from `turso db show <name> --url` and `turso db tokens create <name>`.

import { createClient } from "@libsql/client";
import { execSync } from "node:child_process";

const url =
  process.env.DATABASE_URL?.trim() || process.env.TURSO_DATABASE_URL?.trim() || "";
if (!/^(libsql|https?|wss?):\/\//i.test(url)) {
  console.error(
    "DATABASE_URL (or TURSO_DATABASE_URL) must be a remote libSQL/Turso URL (libsql://…).\n" +
      "Local development uses the plain SQLite client — `bun run db:push`.",
  );
  process.exit(1);
}
const authToken =
  process.env.DATABASE_AUTH_TOKEN?.trim() ||
  process.env.TURSO_AUTH_TOKEN?.trim() ||
  undefined;

const ddl = execSync(
  "./node_modules/.bin/prisma migrate diff --from-empty --to-schema-datamodel prisma/schema.prisma --script",
  { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
);

console.log(`2/3 · making the DDL idempotent …`);
const sql = ddl
  .split("\n")
  .filter((line) => !line.trim().startsWith("--")) // strip comments
  .join("\n")
  .replace(/CREATE TABLE (?!"IF NOT EXISTS")/g, "CREATE TABLE IF NOT EXISTS ")
  .replace(/CREATE (?:UNIQUE )?INDEX (?!"IF NOT EXISTS")/g, (m) => `${m}IF NOT EXISTS `);

const statements = sql
  .split(";")
  .map((s) => s.trim())
  .filter(Boolean);

console.log(`3/3 · applying ${statements.length} statements to the remote database …`);
const client = createClient({ url, authToken });
for (const stmt of statements) {
  await client.execute(stmt);
}

const tables = await client.execute(
  "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
);
console.log(
  `Done. Tables now in the remote database: ${tables.rows.map((r) => r.name).join(", ")}`,
);
console.log(
  "\nNext: in Vercel connect Turso from the Marketplace (Storage → Turso)\n" +
    "or set DATABASE_URL + DATABASE_AUTH_TOKEN (or TURSO_DATABASE_URL +\n" +
    "TURSO_AUTH_TOKEN) in Settings → Environment Variables, then redeploy.",
);

// F08 · nothing above logs the database URL or auth token — the script
// prints statement counts and table names only, which carry the useful
// diagnostics without leaking connection details.
