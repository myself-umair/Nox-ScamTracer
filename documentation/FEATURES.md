# ScamTracer — Feature Documentation

Every feature below is verified against the current code. Where something is *not* implemented, it says so explicitly.

---

## A · Investigation inputs

| Input | Accepted via | Engine path |
| --- | --- | --- |
| Suspicious message / text | console MESSAGE tab, WhatsApp text | `analyzeMessageText` heuristics + AI intake gate for indicator-less text |
| URL / link | console LINK tab, WhatsApp text | lexical rules, live checks, threat feeds, VirusTotal |
| Domain | console LINK tab, extracted from messages | lexical + RDAP + feeds |
| IP address | console MESSAGE/LINK tab | ipwho.is + live network checks |
| Phone number | console MESSAGE tab, WhatsApp text | format analysis + ScamCallers mirror |
| File hash (SHA-256 etc.) | console MESSAGE tab, WhatsApp text | MalwareBazaar/VirusTotal hash intel |
| File (≤ 10 MB) | console FILE tab, WhatsApp bridge attachment | SHA-256, magic-byte sniffing, static signatures (incl. EICAR), macro/double-extension rules |

**Not supported (honestly declined):** images/screenshots (no OCR), QR codes, audio/video. The Meta Cloud API webhook path does not fetch media and says so in the user's language.

**Oversized text** is truncated transparently: the engine analyzes the first 4,000 characters and records an explicit "Input truncated" finding + check entry in the case file — nothing is silently ignored.

## B · Investigation results

Every case returns:

- **Verdict** — one of `malicious / likely_scam / suspicious / no_known_threat / inconclusive`
- **Risk score** 0–100 with severity and confidence
- **Evidence ledger** — each finding is a verifiable observation (source, timestamp, severity, independence group)
- **Checks performed** — what ran, what was skipped, what errored (rendered honestly; failures are never shown as "clean")
- **Database matches** — per-feed hit/clean/error status; a miss is reported as "no hit — heuristics only", never as "safe"
- **AI interpretation** — when the AI gate produced one, rendered *clearly labeled* as AI, never as evidence
- **Recommended action** — deterministic, risk-tier-policy-driven (never AI-written)
- **Reporting guidance** — for confirmed-malicious results (platform reporting, NCCIA for Pakistan cybercrime, bank when financial exposure)
- **Friendly case reference** — `NOX-XXXXXX` (derived from the internal token, display-only, resolvable in chat via `report NOX-XXXXXX`)
- **Technical report** — browser modal, downloadable PDF, standalone HTML

The verdict, score and evidence are determined by the deterministic engine; the AI only interprets and explains.

## C · Reporting

- **Case report modal** (web) — sandboxed render with Open in tab / Print / Download PDF / Download HTML; responsive from desktop (1024 px) to mobile (near full-width with safe margins), no horizontal overflow, long URLs and specimen text wrap
- **PDF report** — real branded document via pdf-lib (serverless-safe); English-only body (standard PDF fonts cannot encode Urdu script — stated honestly in the delivery message)
- **Standalone HTML report** — printable, same SOC case-file layout
- **In-chat full report** — complete stored analysis as chat text (`full report` / `REPORT`)
- **Details view** — expanded explanation from the stored case (`tell me more` / `MORE`)

## D · Follow-up interaction (WhatsApp + simulator)

Verified commands and natural-language equivalents:

| Intent | Triggers |
| --- | --- |
| Details | `MORE`, `tell me more`, `explain why`, `explain the score`, `show me the evidence`, `aur batao`, `saboot dikhao` |
| Full report | `REPORT`, `full report`, `detailed report`, `poori report`, `mukammal report` |
| PDF | `PDF`, `pdf bana do`, `download the report`, `report ki file` |
| Case by reference | `report NOX-XXXXXX` (also accepts the full internal token) |
| Status | `STATUS` — engine status + case count |
| Help | `HELP` |

Follow-ups resolve through per-sender context (WhatsApp JID or per-browser simulator id). Explicit `clear` / `reset` / `start over` / `new chat` drop only the conversational reference — database cases, evidence and reports are never deleted, and nothing on the user's phone is touched. After **5 minutes of inactivity** the case reference resets itself so a stale follow-up can never answer against an old case.

## E · Nox identity & creator information (deterministic facts)

- `who are you?` / `tum kon ho` → introduction: Nox, ScamTracer's AI investigation assistant (no creator info)
- `who created you?` / `kisne banaya` → Umair Jamal, Pakistani college student, cybersecurity enthusiast and aspiring SOC analyst
- `creator links` → LinkedIn https://www.linkedin.com/in/myself-umair/ · Portfolio https://umairjamal.vercel.app · Email umairjamal@proton.me · ScamTracer https://scamtracer-nox.vercel.app
- `what can you do?` / website / demo questions → official website + simulator pointers only

These answers come from stored facts (`surface-router.ts` deterministic layer) — they never depend on a model being up and never improvise.

## F · Website areas

- **Hero** — product intro with Nox branding and live engine status
- **Console** — MESSAGE / LINK / FILE tabs, sample buttons, run log, verdict panel with risk gauge, threat radar, evidence table, database grid, report modal
- **WhatsApp Bot section** — product explanation + the live **simulator** phone mock
- **War Room** — real telemetry: cases investigated, threats caught, clean-pass rate, 14-day activity chart (real per-day counts from the case database), verdict distribution donut, intel grid (mirror snapshot labeled as such + live network sources), Recent Case Files (newest real stored investigations with friendly refs and relative timestamps; click a row to open its report)
- **Creator** — Umair Jamal with verified links

## G · WhatsApp simulator

The simulator is a web-based interface that exercises the engine's WhatsApp-style interaction flow through the same `/api/whatsapp` endpoint the real bot uses — same surface router, same investigations, same follow-ups, same language handling. It uses a per-browser sender id (localStorage) so follow-ups and resets stay scoped to your session.

### Simulator vs real bot

| Aspect | Simulator | Real bot (Baileys bridge) |
| --- | --- | --- |
| Engine | identical (`/api/whatsapp`) | identical |
| Sender identity | per-browser UUID | WhatsApp JID per chat |
| Files | upload from device (≤ 10 MB) | attachments forwarded by WhatsApp (≤ 10 MB) |
| Pairing | none | QR pairing on the host machine |
| Hosting | part of the website | self-hosted process on the owner's machine/VPS |
| Session resets | same commands, engine-side | same commands, engine-side |

## H · Real WhatsApp bot

- **Architecture**: separate Node.js process (`nox-whatsapp-bot`), Baileys multi-device library, QR pairing, zero Meta dashboard dependencies
- **Flow**: `WhatsApp ⇄ bridge → ENGINE_URL/api/whatsapp → reply (text or PDF document)`
- **Sender-specific context** — per-chat language memory, follow-ups, rate limiting (15 messages / 5 min / chat at the bridge, engine-side investigation limit behind it)
- **Reliability** — duplicate-message de-dup, exponential reconnect backoff (3s→60s), engine reachability probe at boot, health endpoint
- **Session/auth** — stored locally in `private/auth` (gitignored); never committed; re-scan only if deleted/revoked
- **Honest limits** — needs the host process running; not hosted by Vercel; Meta Cloud API is a roadmap item only

Deployment details: [DEPLOYMENT.md](DEPLOYMENT.md).
