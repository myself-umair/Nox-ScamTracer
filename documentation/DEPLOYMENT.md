# Deployment guide — Nox · ScamTracer

ScamTracer has two separately operated pieces:

1. **Website and investigation engine:** Next.js application deployed to Vercel.
2. **Real WhatsApp bridge:** separate Baileys process, run by its operator on a computer or VPS. It forwards messages to the website API and is not automatically hosted by Vercel.

The website's WhatsApp simulator runs in the browser and calls the same `/api/whatsapp` engine flow. It does not require WhatsApp pairing.

Live website: https://scamtracer-nox.vercel.app

## 1. Database configuration

### Local development

Local development uses SQLite through Prisma.

From `website/`:

```bash
cp .env.example .env
```

Keep one local database URL in `website/.env`:

```env
DATABASE_URL=file:../db/custom.db
```

Then generate Prisma Client and create/update the local schema:

```bash
bun install
bun run db:generate
bun run db:push
```

### Production on Vercel: Turso/libSQL

The deployed application should use Turso for persistent case storage. A local SQLite file on a serverless filesystem is not a durable production database.

In the Vercel project:

1. Open **Storage** and connect the Turso integration if it is not already connected.
2. Open the integration's environment-variable view and identify `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`.
3. In **Settings → Environment Variables**, confirm both are available to the Production environment.
4. Remove any local/file-based `DATABASE_URL` from the Vercel Production environment. The current resolver checks `DATABASE_URL` before `TURSO_DATABASE_URL`; a file URL would shadow the Turso URL.
5. Save the environment settings and redeploy.

The application accepts either `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN`, or the aliases `DATABASE_URL` + `DATABASE_AUTH_TOKEN`. Prefer the Turso-prefixed names for the Vercel Marketplace integration.

### Apply the remote schema

The remote database must have the Prisma schema applied. From `website/`, run:

```bash
bun run db:push:remote
```

The script expects a remote libSQL/Turso URL and token in the process environment. It resolves `DATABASE_URL` before `TURSO_DATABASE_URL`, so ensure no local `DATABASE_URL=file:...` is loaded when running it. If necessary, temporarily remove/comment out that local line in `.env` for the remote schema push, then restore it for local development. Do not commit credentials.

The script generates DDL from `prisma/schema.prisma` and applies it to the remote database. It is an initial/schema-sync helper, not a versioned migration system. `CREATE TABLE IF NOT EXISTS` does not add newly introduced columns to existing tables. For future schema changes, use reviewed migrations and back up production data before applying them.

> **Schema note (this release):** `ThreatFeed.lastSync` was renamed to `ThreatFeed.seededAt` (it always represented the seed-run time, never a live sync), and `records` now stores the true local mirror size. For a remote database, back it up, then either re-create the ThreatFeed table from the new schema or run the seed refresh — `ensureIntelSeeded()` re-upserts the feed rows with honest values on every boot, so simply deploying the new code and hitting any scan endpoint heals the feed table locally; for remote Turso, apply the new DDL to a fresh database or migrate manually.

### Verify production database

After redeploying, open:

```text
https://scamtracer-nox.vercel.app/api/status
```

Check that the database reports:

- `mode: "turso"`
- `source: "TURSO_DATABASE_URL"` (unless you intentionally use the aliases)
- `persistent: true`
- `reachable: true`
- `caseCount` as a number

Do not share the full environment variables or tokens when asking for help. The status endpoint should never expose the token value.

## 2. AI provider configuration

Set `AI_PROVIDER` to one of:

- `gemini` — requires `GEMINI_API_KEY`.
- `glm` — requires `GLM_API_KEY` when running outside a Z.ai-managed runtime; `GLM_API_BASE` may override the REST endpoint.
- `none` — disables AI calls and uses deterministic fallback behavior.

Optional settings:

- `AI_MODEL` — model override.
- `AI_TIMEOUT_MS` — per-call timeout.

Important: the current `/api/status` endpoint reports provider selection and whether required credentials are configured. It does not perform a live Gemini generation request. A configured key should not be described as proof that model inference is healthy. Verify AI with a controlled integration test or a test message and inspect server logs/AI-specific telemetry if available.

AI does not own verdicts, risk scores, evidence or recommended actions. It is used for selected classification and explanation tasks; deterministic fallback behavior is expected when the provider fails.

## 3. Deploy the website to Vercel

1. Push the repository to GitHub.
2. In Vercel, import the repository and select the `website/` directory as the project root if the repository is configured as a monorepo.
3. Confirm the framework is Next.js and the install/build commands match `website/package.json`.
4. Configure the Production environment variables described above.
5. Deploy, then verify `/api/status` and run a harmless test investigation.

If the Vercel project already has the correct root directory configured, do not change it unnecessarily.

## 4. Run the real WhatsApp bot

The bot bridge is a separate Node.js process. Follow the current instructions in `bot/README.md` and the bot package's own `.env.example`.

At minimum, configure the bridge's `ENGINE_URL` to:

```env
ENGINE_URL=https://scamtracer-nox.vercel.app
```

Install dependencies and start it using the commands documented by the bot package. Scan its terminal QR code from WhatsApp → Linked devices.

The WhatsApp linked-device session is sensitive authentication material. Keep the auth/session directory private and gitignored. Do not upload it to GitHub, share it, or include it in screenshots.

The bridge must remain running for the real bot to respond. Vercel hosting the website does not keep the Baileys bridge alive.

## 5. Local development

Terminal 1 — website/engine:

```bash
cd website
cp .env.example .env
bun install
bun run db:generate
bun run db:push
bun run dev
```

Terminal 2 — optional bot bridge:

```bash
cd bot
# Follow bot/README.md; set ENGINE_URL=http://localhost:3000
```

Check the bot directory's actual package scripts before choosing `npm start`, `bun run dev` or a process manager command.

## 6. Data retention & deletion

**What is stored:** every investigation stores a masked/truncated input preview, the structured verdict/evidence JSON, and timestamps. Raw user files are hashed and analyzed in memory — file bytes are never persisted. WhatsApp sender identities are stored as opaque session keys (JID / wa_id) to keep follow-ups isolated per user.

**Retention policy:**

- Cases older than **90 days** are eligible for automatic deletion (configurable via `RETENTION_DAYS`).
- Scheduled sweep: `POST /api/case/prune?days=90` — idempotent, safe to call from Vercel Cron daily. Never touches intel feeds or sender sessions.
- Manual sweep (local/self-hosted): `bun run db:prune` (optionally `RETENTION_DAYS=30 bun run db:prune`).
- Single-case deletion (right-to-erase): `DELETE /api/case/<token>` — knowing the unguessable case token is the authorization, the same capability model as the public report links.
- Active investigations are never pruned mid-conversation: only `createdAt` older than the retention window is removed, and sender sessions simply answer "case not found" afterwards.

## 7. Pre-deployment safety checklist

- `.env` and all real credentials are excluded by `.gitignore`.
- Turso auth tokens are stored only in the deployment environment, never in source control.
- WhatsApp linked-device auth/session directories are excluded from source control.
- Vercel Production has Turso variables and no conflicting local `DATABASE_URL`.
- `GET /api/status` reports the expected database mode and reachability.
- AI provider and key match the selected `AI_PROVIDER`.
- The deterministic behavior suite passes:

```bash
AI_PROVIDER=none bun tests/nox-behavior.ts
```

- A controlled live-AI check is run separately when AI credentials/credits are available.
