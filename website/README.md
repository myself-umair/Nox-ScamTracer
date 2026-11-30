<p align="center">
  <img src="public/nox/sticker-detective.png" alt="Nox — the ScamTracer detective cat" width="300" />
</p>

<h1 align="center">NOX · SCAMTRACER — Website & Engine</h1>

<p align="center">
  <strong>Scams hide in the dark. Nox doesn't.</strong><br/>
  Forward a suspicious link, message, phone number or file — get back a verdict <em>and the proof behind it</em>, in English, Roman Urdu or Urdu.
</p>

<p align="center">
  <a href="#-live-demo">Live Demo</a> ·
  <a href="#-key-features">Features</a> ·
  <a href="#-how-to-use-scamtracer">How to use</a> ·
  <a href="#-investigation-pipeline">Pipeline</a> ·
  <a href="#-architecture">Architecture</a> ·
  <a href="#-testing--validation">Testing</a> ·
  <a href="../documentation/README.md">Full docs</a>
</p>

<p align="center">
  <img alt="platform" src="https://img.shields.io/badge/platform-WhatsApp_·_Web-25D366?style=flat-square" />
  <img alt="stack" src="https://img.shields.io/badge/stack-Next.js_16_·_TypeScript_·_Prisma-111111?style=flat-square" />
  <img alt="AI" src="https://img.shields.io/badge/AI-GLM_·_Gemini_·_deterministic_fallback-7c3aed?style=flat-square" />
  <img alt="tests" src="https://img.shields.io/badge/behavior_suite-193_checks_passing-34d399?style=flat-square" />
  <img alt="built for" src="https://img.shields.io/badge/built_for-GDGoC_COMSATS_Lahore_2026-f9ab00?style=flat-square" />
</p>

---

## What is ScamTracer?

**ScamTracer** is an evidence-backed scam-investigation platform for ordinary people. Send it anything suspicious — a forwarded "your account is locked" SMS, an Easypaisa/JazzCash payment demand, a fake parcel-delivery notice, a phishing link, a too-good-to-be-true job offer — and it returns a **verdict, a risk score, the exact red flags, and what to do next**, in plain language.

**Nox** is its AI investigation assistant: a detective cat with a professional voice on WhatsApp and on the web. Nox explains findings; he never guesses them.

| Investigation console | War Room |
| --- | --- |
| ![Console](../evidence/screenshots/website/02-console-scam-verdict.png) | ![War Room](../evidence/screenshots/website/07-war-room-telemetry.png) |

## The problem we are solving

Scam messages work because they arrive where people already trust each other: WhatsApp. In Pakistan, fake parcel-fee demands, OTP theft, Easypaisa/JazzCash impersonation, "new number, it's me" account takeovers, fake job offers and bank "verification" texts are everyday risks. Victims — especially older or less technical people — have **no way to check** whether what they're looking at is real:

- Search engines won't parse a forwarded message.
- Antivirus doesn't read chat text.
- Calling the "helpline" in the message is exactly what scammers want.

**ScamTracer fixes that with the tool everyone already has open.** Forward the suspicious thing to Nox and receive an evidence-backed verdict — the same engine is available as a web console with full technical case files.

## Our solution

One investigation engine, two front doors:

1. **The web console** — paste a message/link/file, watch the investigation run, read the full technical case file, download a PDF.
2. **The WhatsApp bot** — Nox, self-hosted via a tiny Baileys bridge, so the investigation happens *inside the chat where the scam arrived*. A browser **simulator** on the website exercises the identical engine flow, so judges can try the WhatsApp experience instantly without pairing a number.

Every verdict is one of five, always with evidence: **MALICIOUS · LIKELY SCAM · SUSPICIOUS · NO KNOWN THREAT · INCONCLUSIVE**. "No known threat" explicitly never means "safe" — Nox says so in the same breath.

## Live demo

- **Web console:** [https://scamtracer-nox.vercel.app](https://scamtracer-nox.vercel.app) — run a real investigation in the browser, no login.
- **WhatsApp simulator:** on the same site, the *"Nox lives in your chats"* panel runs the live engine through the WhatsApp interaction flow.
- **Real WhatsApp bot:** self-hosted by the creator via QR pairing (see [Deployment](../documentation/DEPLOYMENT.md)).
- Try the console's built-in samples: a lottery scam, a family-impersonation plea, a phishing link, the EICAR antivirus test file (harmless, industry standard) — and a casual chat, which the AI intake gate politely declines to "investigate" because it isn't a scam.

![Case report modal](../evidence/screenshots/website/04-case-report-modal.png)

## Key features

**Investigation inputs**
- Suspicious **messages** (English, Roman Urdu, اردو — quoted specimens stay evidence, not instructions)
- **Links / domains** — 40+ lexical rules, DNS (DoH), RDAP domain age, IP intel
- **IP addresses** and **phone numbers** (format + scam-caller listings)
- **File hashes** (SHA-256 and friends) and **files up to 10 MB** (magic-byte sniffing, static signatures incl. EICAR, macro/double-extension rules)

**Investigation results**
- Verdict, risk score (0–100), severity + confidence
- Evidence ledger: every finding is a verifiable observation with source and timestamp
- Real database cross-checks with per-source results and latencies
- AI interpretation rendered *clearly labeled as AI*, never as evidence
- Friendly case reference (`NOX-XXXXXX`) quoted on every verdict, report and PDF
- Printable / downloadable **technical case file**: browser report, PDF, standalone HTML

**Conversational follow-ups** (WhatsApp + simulator)
- `tell me more` / `explain why` → expanded explanation from the stored case
- `full report` / `REPORT` → the complete stored analysis
- `PDF` / `pdf bana do` → a real branded PDF document
- `report NOX-XXXXXX` → any case on file, by its friendly reference
- `who are you?` / `who created you?` → deterministic facts, never generated
- `clear` / `reset` / `start over` / `new chat` → fresh session (saved cases untouched)
- 5-minute inactivity reset — a stale "tell me more" can never answer against an old case

**Guardrails & responsible handling**
- Investigation-shaped content can't be misrouted into greetings or identity answers — long pasted notifications are investigated, not chatted away
- Language is resolved in code: your question decides the reply language, the quoted scam text never does
- Inputs beyond the 4,000-character limit are analyzed up to the limit and the case file discloses exactly how much was read
- Cached lookups are per-input (full-text hash keys) and cached results never masquerade as fresh investigations
- Follow-up context is scoped per sender; resets never resurrect a cleared case
- Failed/unavailable checks render as `error`/`skipped` — never as "clean"
- Rate limiting protects the engine (see below)

## The web experience

The site is a single dark, evidence-first dashboard with five stops — **Hero · Scan Console · WhatsApp simulator · War Room · Creator** — plus:

- **Responsive navigation:** a desktop header nav and a mobile **bottom app bar** (icon + label, active-section highlighting, safe-area aware) so the menu never floats over page content on phones.
- **Professional footer:** brand block, Navigate / Connect columns and a visible engine-version chip.
- **Readable chart tooltips:** hovering the War Room charts shows a headed tooltip card (day or verdict name, color-matched dot, count and share) in light text on a dark surface — no dark-on-dark guessing.
- Live engine telemetry: the header probes `/api/stats` and shows ENGINE ONLINE / UNREACHABLE honestly.

## How to use ScamTracer

| Step | Web console | WhatsApp / simulator |
| --- | --- | --- |
| 1 | Paste the suspicious message, link, number or hash — or drop a file | Just forward it to Nox |
| 2 | Hit **RUN INVESTIGATION** | Nox replies "running the investigation…" |
| 3 | Read the verdict, evidence and recommended action | Get the verdict in chat, in your language |
| 4 | Open the full case file → print / PDF / HTML | Reply `MORE`, `REPORT` or `PDF` |

Example exchange (simulator, real engine):

![WhatsApp simulator](../evidence/screenshots/whatsapp-simulator/02-simulator-roman-urdu-investigation.png)

## Meet Nox

<p align="center"><img src="public/nox/sticker-sneaking.png" alt="Nox sticker" width="400" /></p>

Nox is ScamTracer's detective cat — observant, composed, quietly confident. Personality rules:

- **Conversations** can carry his subtle detective-cat charm.
- **Security reports are strictly professional** — no theatrics, no emoji, no exaggeration beyond the evidence.
- **Identity is fact, not generation**: "who are you?" and "who created you?" are answered from stored facts (creator Umair Jamal, role, official links). A dead AI model degrades vocabulary, never truthfulness.

## WhatsApp bot

The real bot is a tiny bridge process (`nox-whatsapp-bot`, ~2 dependencies) you run on your own machine or VPS — get it from [`bot/nox-whatsapp-bot.zip`](../bot/nox-whatsapp-bot.zip) and follow [`bot/README.md`](../bot/README.md):

- **Same engine as the website** — no weaker "bot brain". WhatsApp replies and web verdicts come from the same code path (only a `channel` field differs).
- **QR pairing** — scan once from WhatsApp → *Linked devices*; the session persists locally in `private/auth` (gitignored — it *is* the login, never commit it).
- **Sender-scoped context** — follow-ups, resets and language memory are per chat, never shared between users.
- **Honest limits**: the bridge forwards files it can download (≤10 MB); the optional Meta Cloud API webhook path does not fetch media and says so plainly.
- Reliability extras: duplicate-message de-dup, per-chat rate limits, exponential reconnect backoff, engine health probe at boot.

The **website simulator** exercises the same engine through the same conversational flow (`/api/whatsapp`) — it is a web-based interface, not a separate brain. Differences are documented in [FEATURES.md](../documentation/FEATURES.md#simulator-vs-real-bot).

## Investigation pipeline

```
                 ┌──────────────────────────────────────────────────────────┐
 user artifact ──▶ 1 · DETERMINISTIC INTAKE  type detection + IoC extraction │
                 └────────────┬─────────────────────────────────────────────┘
                              │
            plain text, no links/numbers/hash?│artifact (url/ip/phone/hash/file)
                              ▼                        │
                 ┌────────────────────────┐            │
                 │ 2 · AI INTAKE GATE     │            │
                 │ relevant vs. chatter   │  reject ──▶ polite decline
                 │ (1 cached AI call)     │──▶ investigate
                 └────────────┬───────────┘            │
                              ▼                        ▼
     ┌────────────────────────────────────────────────────────────────┐
     │ 3 · EVIDENCE ENGINE (deterministic — the AI never decides)     │
     │   heuristics (40+ rules) · DNS DoH · RDAP · ipwho.is           │
     │   8 seeded intel feeds · VirusTotal API (or cached mirror)     │
     └────────────┬───────────────────────────────────────────────────┘
                  ▼
     ┌────────────────────────┐   ┌──────────────────────────────────┐
     │ 4 · CORRELATE + SCORE  │──▶│ 5 · RISK-TIERED NARRATION        │
     │ verdict · severity ·   │   │ summary + "why" bullets written  │
     │ confidence · risk 0-100│   │ in the user's language, tone     │
     └────────────────────────┘   │ matched to the risk tier (calm   │
                                  │ when calm, firm when serious) —  │
                                  │ recommendations are deterministic,
                                  │ confirmed-malicious results add  │
                                  │ reporting guidance (NCCIA etc.)  │
                                  │ deterministic fallback if AI down│
                                  └──────────────────────────────────┘
```

**Division of labor is deliberate:**

- **Deterministic code owns truth.** Every finding is a verifiable observation (a feed hit, a DNS answer, a lexical fact). Verdict, score and severity come from a versioned rule ladder — the AI cannot move them.
- **AI does semantics only.** GLM (default, via Z.ai) or Gemini classifies ambiguous plain-text as scam-vs-chatter *before* the engine burns cycles, and writes the plain-language explanation *after* the verdict exists — tone-constrained to the risk tier, language-checked, theatrics-filtered. Malformed, wrong-language or theatrical output always degrades to deterministic fallbacks. It can never write the recommended action or invent findings.
- **Language is routed in code.** English in → English out; Roman Urdu in → Roman Urdu out; Urdu script in → Urdu script out. The user's own words decide — a quoted Roman-Urdu scam inside an English question keeps the conversation (and the verdict) in English.
- **Risk communication is policy, not vibes.** 0–24 reassuring · 25–49 cautious, explain indicators, no delete/block/report by default · 50–74 firm, hold risky actions · 75–100 direct and urgent. Urgency alone never becomes "delete it".
- **Confirmed malicious is decisive.** A verified threat-intel match produces clear language, source attribution, protective steps, preserve-evidence advice and reporting destinations (platform of origin, NCCIA for Pakistan cybercrime, bank when money is involved) — never vague "might be suspicious" wording, never fabricated sources.
- **Provider switch is one env var.** `AI_PROVIDER=glm|gemini|none` with per-call timeouts, a process-level rate limit, prompt caching, and identical JSON contracts — no code changes to switch. With `none`, every feature still works on deterministic fallbacks.

## Architecture

- **Web app + engine**: Next.js 16 (App Router, TypeScript strict) — API routes (`/api/scan`, `/api/whatsapp`, `/api/whatsapp/webhook`, `/api/report/[token]`, `/api/case/[token]`, `/api/stats`, `/api/status`, `/api/case/prune`) serve both surfaces.
- **Engine library** (`src/lib/engine/`): input evaluation, message gate, surface router, heuristics, live checks, intel feeds, VirusTotal, correlation, scoring, narration, follow-ups, PDF/HTML reports, language routing, per-sender case context.
- **Database**: Prisma + SQLite (dev) / Turso libSQL (prod) — `ScanCase`, `ThreatFeed`, `IntelIndicator`, `CaseSession`.
- **Bot bridge**: separate Node.js process (Baileys), talks to `/api/whatsapp` with a sender identity.
- Full details in [ARCHITECTURE.md](../documentation/ARCHITECTURE.md).

## Technology stack

Next.js 16 (App Router, TypeScript strict) · Tailwind CSS 4 · shadcn/ui · Prisma + SQLite/Turso · GSAP + Recharts · Z.ai GLM / Google Gemini (switchable, with deterministic fallbacks) · pdf-lib (serverless-safe PDF) · Baileys (WhatsApp bridge) · Vercel-ready.

## Verified integrations & intelligence sources

| Source | Kind | Status |
| --- | --- | --- |
| ScamTracer Intel DB | message/url/domain/hash mirror | seeded mirror, clearly labeled |
| PhishTank · OpenPhish · URLhaus | url/domain | seeded mirror adapters |
| Spamhaus DBL | domain | seeded mirror adapter |
| ScamCallers | phone | seeded mirror adapter |
| MalwareBazaar | file hash | seeded mirror incl. real public hashes (EICAR, WannaCry) |
| VirusTotal | url + file hash | **live with `VT_API_KEY`**, honest cached mirror without |
| Google DNS (DoH) | network | **live, keyless** |
| RDAP registry | domain age | **live, keyless** |
| ipwho.is | IP/ASN intel | **live, keyless** |
| GLM (Z.ai) / Gemini | AI narration + gate | live with key / bundled SDK; `none` disables AI entirely |

"Seeded mirror" = a labeled local store that ships with the engine so the multi-database grid works out of the box; adapters exist for connecting live feeds. The engine never invents database hits — a miss is reported as *no hit*, not "safe".

## Database & persistence

SQLite via Prisma. Every investigation is stored as a `ScanCase` (verdict, score, evidence ledger, indicators, check results, AI context read, timestamps). Resetting a chat clears only the conversational reference — case files, evidence and reports stay.

**Production (Vercel/serverless) uses Turso** — the hosted, SQLite-compatible libSQL database with a free tier and a one-click Vercel Marketplace integration. The engine switches between the local SQLite file (dev) and Turso (prod) automatically from the URL scheme, through the `@prisma/adapter-libsql` driver adapter — no schema changes needed. **Full setup: [DEPLOYMENT.md](../documentation/DEPLOYMENT.md)**; live self-check at `GET /api/status`.

## AI & deterministic analysis

The AI layer has exactly three jobs: relevance gating (one cheap cached call), contextual reading (clearly labeled), and plain-language narration (tone- and language-constrained). Everything that matters — verdict, score, evidence, recommendations, reporting guidance — is deterministic and versioned. All 193 behavior-suite checks pass with **AI fully disabled**.

## Rate limiting

Verified from the current implementation:

- **Web investigations** (`/api/scan`): 20 per 5 minutes per IP
- **WhatsApp investigations** (`/api/whatsapp`): 20 per 5 minutes per sender — conversational replies (greetings, follow-ups, identity) are not counted
- **PDF report downloads**: 20 per 5 minutes per IP
- **Telemetry** (`/api/stats`): 120 per minute per IP

Counting is a fixed window per key, in-process. When a limit is reached, the engine answers with a friendly "too many investigations in a row" message instead of an error, and the window resets on its own — no secrets exposed, no headers emitted that would help abuse.

## Testing & validation

The behavior suite lives in `tests/nox-behavior.ts` — run it yourself:

```bash
bun run test:behavior        # 193 deterministic checks, AI disabled
bun run test:ai-routes       # AI-path suite against stubbed GLM + Gemini transports
bun run test                 # both
```

**193 deterministic checks, all passing with AI fully disabled**, covering: language detection & memory · conversational-vs-specimen language resolution (all 9 verdict-language cases) · long-input routing · reset commands · 5-minute inactivity reset · follow-up routing & misroute guards · risk tiers & urgency-only policy · confirmed-malicious guidance · verdict shells in all three languages · friendly case references · PDF generation · brand enforcement · fresh-vs-repeated input integrity · transparent truncation · per-sender session isolation · disjoint verdict bands.

The AI-path suite (`tests/nox-ai-routes.ts`) spins up a local stub server in both wire formats (OpenAI-compatible chat-completions and Gemini `generateContent`), points the real provider transport at it, and verifies the LLM-primary routing plus every failure mode (malformed output, HTTP 500, timeout, unreachable endpoint) and the security guards (no fabricated verdicts, creator facts, product links, language consistency).

Browser-verified this round (desktop 1440 px and mobile 390 px): redesigned footer, mobile bottom navigation bar with active-section highlighting, War Room chart tooltips (verdict + activity charts) with readable headings, hero and console flows, zero horizontal overflow.

See [TESTING.md](../documentation/TESTING.md) for the full matrix, including what was *not* re-run and why.

## Local developer setup

The app lives in `website/`:

```bash
git clone https://github.com/myself-umair/Nox-ScamTracer
cd Nox-ScamTracer/website
bun install                  # or npm install
cp .env.example .env         # defaults work for local SQLite
bun run db:push              # create + seed the schema
bun run dev                  # http://localhost:3000
```

Everything is environment-driven — **no keys are required to run**, only to unlock optional depth:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | SQLite file (auto-created + seeded by `db:push`) |
| `AI_PROVIDER` | `auto` (default — failover chain) · `gemini` · `groq` · `glm` · `none` |
| `AI_MODEL` / `GEMINI_MODEL` / `GROQ_MODEL` / `GLM_MODEL` | optional first-candidate model override per provider |
| `GLM_API_KEY` / `GLM_API_BASE` | direct GLM REST calls for Vercel/self-hosted deploys |
| `GEMINI_API_KEY` | Google AI Studio key — default lead provider |
| `GROQ_API_KEY` / `GROQ_API_BASE` | Groq key — second in the failover chain |
| `VT_API_KEY` | real VirusTotal engine (free tier) — without it, a cached mirror answers honestly |
| `WHATSAPP_*` | only for the optional Meta Cloud API webhook (future — not required) |

Production: `bun run build && bun run start` (standalone output) — or push to Vercel and set the env vars. Point the bot's `ENGINE_URL` at the deployed console and the two share one brain.

## Project structure (this folder)

```
website/
├─ prisma/schema.prisma        # ScanCase · ThreatFeed · IntelIndicator · CaseSession
├─ src/
│  ├─ app/                     # the page + API routes (scan · whatsapp · report · case · stats · status)
│  ├─ components/nox/          # dock · hero · console · WhatsApp demo · war room · creator · footer
│  ├─ lib/ai/provider.ts       # GLM | Gemini | none — one call signature
│  ├─ lib/engine/              # the investigation engine (shared by web + bot)
│  │   ├─ index.ts             # orchestrator: gate → heuristics → intel → VT → score
│  │   ├─ message-gate.ts      # AI relevance filter + context read (cached)
│  │   ├─ surface-router.ts    # intent routing + deterministic identity + language
│  │   ├─ language.ts          # en/roman-urdu/urdu detection, copy packs, brand rules
│  │   ├─ case-context.ts      # per-sender case + language memory, resets
│  │   ├─ recommendations.ts   # risk tiers, advice policy, NCCIA reporting guidance
│  │   ├─ heuristics.ts        # 40+ scam-pattern rules (PK-aware brands)
│  │   ├─ live-checks.ts       # DNS DoH · RDAP · ipwho.is (keyless)
│  │   ├─ feeds.ts / virustotal.ts / seed.ts   # intel databases
│  │   ├─ correlation.ts / scorer.ts           # verdict ladder + risk bands
│  │   ├─ nox-voice.ts         # tier-constrained narration + verdict formatting
│  │   ├─ followups.ts / pdf-report.ts / report-template.ts
│  │   └─ finalize.ts          # case assembly + persistence
│  └─ hooks/ · lib/utils.ts    # small client helpers
├─ tests/nox-behavior.ts       # 193-check deterministic behavior suite
├─ tests/nox-ai-routes.ts      # AI-path suite (stub GLM + Gemini transports)
├─ scripts/                    # db push/prune helpers
└─ public/nox/                 # Nox artwork and brand assets
```

The WhatsApp bridge distribution and the project-wide documentation live at the repository root: [`bot/`](../bot/README.md) and [`documentation/`](../documentation/README.md).

## Known limitations

ScamTracer is an assistive investigation tool — **not** antivirus, not legal proof, not a substitute for your bank's fraud line.

- Findings are only ever real observations; the UI labels AI text as AI text.
- The seeded intel store ships with labeled demo indicators (real published hashes where public, synthetic ones marked as such); connect live feeds via the adapters for production depth.
- SQLite on serverless (Vercel) is per-instance ephemeral — perfect for demos; switch to Turso for durable case history.
- A friendly case reference (`NOX-XXXXXX`) is presentation-only: it resolves by unique prefix lookup, and the full internal ID is printed alongside it in every report.
- Urdu, Roman Urdu and English are first-class everywhere — router, narration, verdict text, follow-ups, errors and reports; the PDF report body is English-only (standard PDF fonts cannot encode Urdu script) and the delivery message says so honestly.
- Image/screenshot scam analysis is **not** implemented (no OCR, no QR decoding) — it is on the roadmap.
- The rate limiter is in-process: correct per server instance, not a distributed quota.

## Future roadmap

**Advanced threat intelligence** — multiple live feeds, cross-source correlation, confidence indicators · **Pakistan-focused scam intelligence** — Easypaisa/JazzCash impersonation, parcel-fee scams, OTP theft, fake job offers, WhatsApp account takeover, social engineering in Urdu/Roman Urdu/English · **Advanced detection** — screenshot/image OCR analysis, QR-code threat analysis, multimodal investigation (all *planned*, none claimed as existing) · **SOC engine enhancements** — incident-style reports, richer correlation · **Product** — better report visualization, accessibility, follow-up UX · **WhatsApp production hosting** — dedicated always-on hosting, session management, monitoring, and a possible future official Meta Cloud API integration.

Details in [ROADMAP.md](../documentation/ROADMAP.md).

## Hackathon context

Built for **GDG on Campus COMSATS Lahore — Problem to Product 2026** (theme: *Smart Society & Civic Innovation* — citizen safety against digital fraud). Judge-oriented docs: [HACKATHON.md](../documentation/HACKATHON.md).

## Creator

**Umair Jamal** — college student, cybersecurity enthusiast, aspiring SOC Analyst (Pakistan). Interested in threat intelligence, DFIR and OSINT.

[LinkedIn](https://www.linkedin.com/in/myself-umair/) · [Portfolio](https://umairjamal.vercel.app) · umairjamal@proton.me

## License

Released under the [MIT License](../LICENSE).

---

<sub>Nox's guarantee: evidence first, plain language always, and never a guess dressed up as a verdict.</sub>
