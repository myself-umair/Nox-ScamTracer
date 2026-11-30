# ScamTracer — Testing & Validation

## Test infrastructure

- **`tests/nox-behavior.ts`** — the deterministic behavior suite. Runs with `AI_PROVIDER=none` (zero AI calls, zero credits) and prints PASS/FAIL per scenario, exiting non-zero on any failure:

  ```bash
  AI_PROVIDER=none bun tests/nox-behavior.ts
  ```

- **`tests/nox-ai-routes.ts`** — the AI-on routing suite. Spins up a local stub server in both wire formats (OpenAI-compatible and Gemini `generateContent`) and points the real provider transport at it — proving the LLM-primary path plus every failure mode (malformed output, HTTP 500, timeout, unreachable endpoint) with the deterministic fallback intact. Runs twice via `bun run test:ai-routes` (GLM leg + Gemini leg).
- **CI** — `.github/workflows/ci.yml` runs lint, strict type-checks and both offline suites on every push and pull request.
- **Live engine checks** — `tests/live-verify.ts`, run against a running dev server; includes the reported Urdu-script greeting case.
- **Browser verification** — Playwright-based agent-browser against the local dev server at desktop (1440×900) and mobile (375×812) viewports.

---

## 1 · Deterministic suite — current status

**193 checks, all passing**:

- Language detection (en / Roman Urdu / Urdu script)
- Surface-router fallbacks with AI unavailable (identity facts, greetings, refusals)
- Long-input routing — the pasted bank-notification case never comes back as the welcome message
- Session reset commands (`clear` / `reset` / `start over` / `new chat`) + 5-minute inactivity reset
- Language-memory confidence (spurious "en" detections do not clobber a learned language; substantial English switches back)
- Risk tiers, urgency-only policy, confirmed-malicious reporting guidance
- Verdict text shells in all three languages (no theatrics)
- Follow-up reports from stored data (details, full report, limitations disclosed)
- PDF generation without AI
- Brand enforcement (ScamTracer / Nox / Umair Jamal / NCCIA; Urdu-script transliterations reverted)
- Full pipeline without AI + benign-message handling
- Fresh vs. repeated inputs (no stale cached verdicts)
- Transparent truncation of oversized inputs
- Follow-up misroute guards (new scam content containing "report"/"explain" is investigated, not answered from an old case)
- Multilingual conversational fallback — Urdu-script greetings (incl. the reported `السلام علیکم` case), identity/creator/product questions, scan asks, scam-shaped text and clarify-without-content, all in English / Roman Urdu / Urdu script

### Added this round — security & isolation (F01–F18 fixes)

- **F01/F04 per-sender isolation** — two senders' in-memory and durable sessions never cross; a reset for one never clears the other; unknown senders get "no case", never another user's latest case; the webhook's channel-wide fallback is gone
- **F06 session activity** — every message refreshes the durable session, so follow-ups survive long conversations and serverless instance resets
- **F05 layered rate limits + sender sanitization** — JIDs pass untouched; garbage/oversized/injection-shaped senders are stripped or IP-fallbacked; the fixed-window limiter engages and recovers
- **F03 never-clean-on-failure** — a failed live VirusTotal lookup returns `error`/`unavailable`, never `clean`; the documented no-key mirror mode stays honestly labeled
- **F11 disjoint verdict bands** — inconclusive 23–39 and suspicious 40–69 no longer overlap; every band verified end-to-end
- **F09 retention** — `deleteCase` removes exactly the requested token; `pruneOldCases` removes only cases older than the retention window

### Added this round — conversational vs. specimen language (Issue A fix)

- English question + quoted Roman-Urdu specimen → `en` (raw content detection says `ro` — the specimen does not win)
- English question + quoted Urdu-script specimen → `en`
- Roman-Urdu question + quoted English specimen → `ro`
- Explicit "Roman Urdu mein baat karo" → `ro`; explicit "reply in English" → `en`
- Bare English specimen → `en`; bare Roman-Urdu specimen → `ro`
- All 9 verdict-language cases from the issue report verified end-to-end through `resolveLang` + `whatsappVerdictText` (English verdicts stay English; Roman-Urdu conversations stay Roman Urdu; switches work in both directions)
- English follow-ups (`tell me more`, `full report`) after an English investigation answer in English

### Added this round — friendly case references (Issue D fix)

- `mPT1UCLrTmblp → NOX-MPT1UC` formatting, punctuation stripping, parse/normalize cases, rejection of too-short words
- WhatsApp verdict text and full reports display the friendly reference

## 2 · Live checks run this round (no AI cost)

- `report NOX-9ZX9KQ` via `/api/whatsapp` → resolved the correct stored case (token `9-zx9kQO3rnVh2`) and returned the full English report — verifying the cleaned-prefix resolution works for tokens containing `-`/`_`.
- Simulator flows in the browser: greeting (`Salam!` → Roman-Urdu reply from the live engine) and `clear` → session-reset confirmation in the remembered language. Zero paid AI calls (deterministic routing).

## 3 · Browser verification this round

The latest round rebuilt three UI surfaces (footer, mobile navigation, chart tooltips) and re-verified them with the browser at desktop 1440×900 and mobile 390×844:

| Check | Result |
| --- | --- |
| Footer redesigned — brand block with the detective sticker, Navigate / Connect columns, visible copyright line and `ENGINE v2.1` chip (no more low-contrast unreadable text) | PASS both widths |
| Mobile navigation — the old floating glass dock (which overlapped the hero, simulator and War Room with wrapped labels) is replaced by a fixed bottom app bar with icons + labels, active-section highlighting and safe-area padding | PASS |
| Bottom bar never covers content — footer gains matching bottom padding on mobile | PASS |
| Verdict donut tooltip — lime verdict heading, color dot, `CASES n · share%` in light text (was: dark-on-dark `NAME : n`) | PASS (SUSPICIOUS 47 · 64%, LIKELY SCAM 15 · 21%) |
| Activity area-chart tooltip — `CASE VOLUME · <day>` heading with SCANS / THREATS rows (73 / 15) | PASS |
| Scrollspy active states on desktop nav + mobile bar | PASS |
| Page errors / console | none |

Previous-round checks that still stand: report modal at 1024 px / 343 px with no horizontal overflow, report buttons reachable, friendly refs + timestamps in the War Room list, simulator greeting + reset flows.

## 4 · Lint

`bun run lint` — clean.

## 5 · Previously executed (not re-run this round)

Per the finalization brief, the earlier validation rounds' results stand unless a change affects them: 99-check deterministic suite, 9 targeted live engine checks (identity facts, urgency-only advice, feed-hit LIKELY SCAM, EICAR MALICIOUS, Roman-Urdu verdict, English-after-Roman-Urdu, fresh-case integrity, follow-ups/PDF), webhook reset/follow-up behavior, long-message simulator investigation. This round touched language resolution, case references, the report modal, and War Room rendering — the deterministic suite re-covers the language and reference paths in full.

## 6 · Not verified in this round (honest gaps)

- **Real Baileys bot end-to-end** — requires a paired WhatsApp session on the owner's machine; not available in this environment. The bridge is unchanged this round except for none of its files; engine-side behavior it consumes is covered by the suite.
- **Live VirusTotal / DNS / RDAP / ipwho.is calls** — network-dependent; not exercised this round (no engine changes touched the live-check path).
- **AI-on narration language** — the narration prompt already hard-constrains language and its output is validated by `languageConsistent`; the *selection* of that language is what changed and is deterministically covered. A live AI round was skipped to conserve credits.
- **PDF rendering of a fresh case** — covered by the deterministic suite (PDF built, 3,140+ bytes); visual PDF inspection was not re-run.
