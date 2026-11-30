// ── ScamTracer · Hermetic test environment ───────────────────────────
// MUST be the first import of every test file. Bun evaluates static
// imports in order, so this module sets the environment BEFORE any
// module that constructs the Prisma client.
//
// DATABASE_URL is FORCED to the repo-local SQLite file (the same one
// `prisma db push` writes) because ambient environments can export a
// DATABASE_URL of their own (CI runners, managed sandboxes) — a
// relative `file:…` default with `??=` would silently lose to that and
// point the engine at an unrelated database. Tests are hermetic: same
// file on every machine, absolute so the Prisma query engine's
// relative-path quirks cannot apply.

process.env.DATABASE_URL = `file:${new URL("../db/custom.db", import.meta.url).pathname}`;

// Default AI mode for behavior tests: disabled (zero credits, zero
// network). Individual suites override this explicitly
// (tests/nox-ai-routes.ts sets its provider per transport leg).
process.env.AI_PROVIDER ??= "none";
