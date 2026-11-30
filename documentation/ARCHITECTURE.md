# ScamTracer — Architecture

## System overview

```text
Web console ───────────────┐
                          ├── Next.js API routes ── shared engine
WhatsApp simulator ───────┤                              │
                          │                              ├── deterministic analysis
Baileys WhatsApp bridge ──┘                              ├── optional AI assistance
                                                         ├── live/mirrored intel checks
                                                         └── Prisma persistence
                                                                  │
                                            Local development: SQLite
                                            Production: Turso/libSQL
```

The web console submits investigations through `/api/scan`. The website simulator and the real Baileys bridge use `/api/whatsapp`. The Baileys bridge is a separately operated process; it forwards messages to the deployed engine using `ENGINE_URL`.

## Request surfaces

| Surface | Entry point | Purpose |
|---|---|---|
| Web investigation console | `POST /api/scan` | Stateless scan submission |
| WhatsApp simulator | `POST /api/whatsapp` | Browser-based WhatsApp-style conversation |
| Real WhatsApp bot | Baileys bridge → `/api/whatsapp` | WhatsApp messages forwarded with sender identity |
| Meta Cloud API webhook | `/api/whatsapp/webhook` | Optional integration path; separate from the Baileys bridge |

The simulator and real bot share the same engine route and conversational logic. Sender identity differs: the simulator uses a browser-scoped sender identifier; the real bridge uses the WhatsApp sender/JID.

## Investigation pipeline

1. **Input intake and parsing** — classify the submission and extract supported indicators.
2. **Message gate** — for plain text without extractable indicators, the AI intake gate may classify whether the content merits investigation. On provider failure or invalid output, the gate fails open and the deterministic investigation path continues.
3. **Deterministic heuristics** — inspect scam patterns and indicator characteristics.
4. **Live checks** — perform supported DNS, RDAP and IP/ASN lookups when applicable.
5. **Threat intelligence** — check the configured/local intelligence data and VirusTotal when configured. Results must distinguish hits, misses, unavailable checks and errors.
6. **Correlation and scoring** — deterministic code computes verdict, severity, confidence and risk score.
7. **Narration** — AI may explain the already-computed result in the requested language. Output is validated; deterministic copy is used when the AI response fails validation or the provider is unavailable.
8. **Finalize and persist** — assemble the result and save the case record.

## AI versus deterministic responsibilities

| Responsibility | Owner |
|---|---|
| Verdict and risk score | Deterministic engine |
| Findings and evidence ledger | Deterministic rules and external check results |
| Recommended action and reporting guidance | Deterministic policy |
| Ambiguous plain-text intake gate | AI-assisted, cached, fail-open |
| Contextual interpretation | AI-assisted where the intake gate returns usable output |
| Plain-language verdict narration | AI-assisted, validated, deterministic fallback |
| Identity and creator facts | Deterministic stored responses |
| Language detection and routing | Deterministic code |

The provider is selected with `AI_PROVIDER=glm`, `gemini` or `none`. `GEMINI_API_KEY` is required for Gemini. `GLM_API_KEY` is required for direct GLM REST calls outside a Z.ai-managed runtime.

`GET /api/status` reports the configured provider, model and credential availability. It does **not** send a live generation request, so `configured: true` is not the same as a successful inference test.

## Database and persistence

### Prisma models

The current Prisma schema defines:

- `ScanCase` — persisted investigation result, evidence, checks, score, report-related fields and timestamps.
- `ThreatFeed` — metadata for intelligence sources.
- `IntelIndicator` — normalized indicators associated with feeds.
- `CaseSession` — durable per-sender WhatsApp/simulator session state, including current case token, language, reset state and activity timestamps.

### Database modes

- **Local development:** SQLite using `DATABASE_URL`, normally `file:../db/custom.db`.
- **Production:** Turso/libSQL using `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`, or the `DATABASE_URL` / `DATABASE_AUTH_TOKEN` aliases.

The current database resolver checks `DATABASE_URL` before `TURSO_DATABASE_URL`. Therefore, a local `DATABASE_URL=file:...` set in the Vercel environment would take precedence over the Turso URL. Production configuration should not contain a conflicting local file URL.

The application uses Prisma with `@prisma/adapter-libsql` for remote Turso connections. The `CaseSession` model provides durable session storage across serverless instances. The in-memory `case-context.ts` module also maintains a bounded process-local context/cache; it should not be described as the sole durable session store.

### Schema changes

The remote `db:push:remote` helper generates DDL from an empty Prisma schema and applies idempotent create statements. It is useful for initial provisioning but is not a complete migration strategy: `CREATE TABLE IF NOT EXISTS` does not modify existing tables when columns change. Use versioned migrations for future production schema evolution.

## Conversational context

The WhatsApp flow supports follow-ups such as details, full report and PDF. Session state is keyed per sender and includes the last case reference and language preference. Explicit reset and inactivity rules clear the conversational reference; they do not delete stored investigations or reports.

`CaseSession` is the durable database representation. The in-memory context module is a process-local layer and can be lost when a serverless instance is recycled; durable lookups must use the database-backed session path.

## WhatsApp bridge

The Baileys bridge is an independent Node.js process:

- pairs through WhatsApp Linked Devices QR flow;
- forwards messages to `ENGINE_URL/api/whatsapp`;
- identifies the sender for per-chat context;
- returns text replies and supported report documents;
- requires the host process to remain online.

The linked-device auth directory is equivalent to a login credential and must never be committed or shared. The bridge is not hosted by Vercel simply because the web application is deployed there.

## Runtime status

`GET /api/status` reports:

- database mode, environment-variable source, token presence (boolean only), reachability, latency and case count;
- AI provider/model and credential configuration;
- VirusTotal configuration mode;
- Meta WhatsApp Cloud API credential presence;
- runtime metadata.

The status route is a configuration and database-health diagnostic. Its AI status is not a live model health check.

## Security and trust boundaries

- Treat submitted messages, URLs, files and extracted text as untrusted input.
- User-submitted instructions must not override system prompts or the deterministic verdict.
- Do not expose API keys, Turso tokens, WhatsApp auth state or internal credentials in logs, reports or status responses.
- Keep rate limits and payload limits enabled on public API routes.
- Label seeded/mirrored intelligence separately from live external lookups.
- Show failed or unavailable checks honestly; a failed lookup is not a clean result.
