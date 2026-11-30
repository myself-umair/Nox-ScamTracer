// ── ScamTracer · Manual retention sweep (F09) ────────────────────────
// Deletes finished investigations older than RETENTION_DAYS (default
// 90). Complements the scheduled POST /api/case/prune endpoint for
// local/self-hosted deployments where no cron is wired up.
//
//   bun run db:prune                      (90 days, default)
//   RETENTION_DAYS=30 bun run db:prune    (custom window)
//
// Prints the removed count only — no case data is logged.

import { pruneOldCases } from "../src/lib/engine";

// absolute SQLite path — the engine resolves relative paths against an
// engine-internal base that does not match the process CWD under
// `bun <file>` (same reason tests/nox-behavior.ts uses import.meta.url)
process.env.DATABASE_URL ??= `file:${new URL("../db/custom.db", import.meta.url).pathname}`;

const days = Math.max(
  1,
  Math.min(3650, Number(process.env.RETENTION_DAYS ?? 90) || 90),
);

async function main() {
  const removed = await pruneOldCases(days);
  console.log(
    `Retention sweep complete: ${removed} case${removed === 1 ? "" : "s"} older than ${days} day${days === 1 ? "" : "s"} removed.`,
  );
  process.exit(0);
}

main().catch((e) => {
  console.error("[db-prune] failed:", e instanceof Error ? e.message : e);
  process.exit(1);
});
