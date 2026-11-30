# ScamTracer — Hackathon Documentation

**GDG on Campus COMSATS Lahore — Problem to Product 2026**
Window: 26 Nov, 8:00 AM – 28 Nov, 8:00 AM PKT · 100% virtual · open to all students.

---

## Theme recommendation

**Theme 01 — Smart Society & Civic Innovation** (citizen safety).

Rationale: the brief's theme 01 explicitly lists *citizen safety* and *local issue reporting*. ScamTracer is a citizen-safety tool: it lets ordinary people verify fraud attempts arriving through WhatsApp, the communication channel used by essentially everyone in Pakistan. It also naturally touches *Business & Financial Inclusion* (Easypaisa/JazzCash fraud protection), but theme 01 is the strongest single fit. The brief allows choosing any theme or "Other" and states judging is based on usefulness and build quality, not theme choice.

## Problem → Solution summary (submission-ready)

**Problem.** Scam messages — fake parcel-fee demands, OTP theft, Easypaisa/JazzCash impersonation, bank "verification" texts, fake job offers — arrive inside WhatsApp, where people are least suspicious. Victims have no way to check a forwarded message: search engines cannot parse it, antivirus does not read it, and the "helpline" inside it belongs to the scammer.

**Solution.** ScamTracer investigates suspicious content with a deterministic evidence engine and explains it in plain language through Nox, a WhatsApp-native AI investigation assistant. Users forward the suspicious thing and receive a verdict (MALICIOUS / LIKELY SCAM / SUSPICIOUS / NO KNOWN THREAT / INCONCLUSIVE), a risk score, the exact red flags, and a safe next step — in English, Roman Urdu or Urdu. Every claim is tied to a verifiable finding; the AI never decides the verdict.

## MVP workflow (one complete user journey)

1. Open https://scamtracer-nox.vercel.app
2. In the console, paste a suspicious message (or use the built-in samples) → **RUN INVESTIGATION**
3. Watch the evidence pipeline run → verdict with risk score, evidence ledger, recommended action
4. Open the full case file → print / PDF / HTML
5. Scroll to the WhatsApp simulator → poke the bot (Salam! / Phishing link / Roman Urdu scam / Who made you?) → same engine, conversational follow-ups (`MORE`, `REPORT`, `PDF`, `report NOX-XXXXXX`)

No login, no setup, no dead ends.

## How judges can try it (3 minutes)

| Minute | Action |
| --- | --- |
| 0:00 | Open the live link; note the War Room telemetry is real (recent cases refresh from the database) |
| 0:30 | Run the "Phishing bait" sample in the console; open the report modal; try Download PDF |
| 1:30 | Scroll to the WhatsApp simulator; press "Salam!" then "Roman Urdu scam"; reply `MORE` |
| 2:30 | Paste any suspicious SMS you have received into the console MESSAGE tab |

## Judging-criteria cross-reference

| Criterion | Points | Where ScamTracer demonstrates it |
| --- | ---: | --- |
| Technical Execution | 25 | Deterministic engine (40+ rules), live keyless intel checks (DNS DoH, RDAP, ipwho.is), optional VirusTotal, cached AI gate/narration with deterministic fallbacks, 193-check behavior suite passing, clean lint, Vercel deployment, progressive GitHub commits |
| Problem & Validation | 20 | Pakistan-specific scam patterns encoded in the engine (Easypaisa/JazzCash, parcel fees, OTP theft); documented scam categories; language support for the actual audience (English/Roman Urdu/Urdu) |
| Solution & Practicality | 15 | Investigation-first workflow with actionable, tier-appropriate advice; follow-ups and friendly case references make results communicable (`NOX-XXXXXX`) |
| Design & Ease of Use | 15 | Dark cyber aesthetic, console + simulator + War Room, responsive report modal (verified at 1440px and 375px), honest empty states and status labels |
| Completeness | 15 | End-to-end live journey: submit → investigate → verdict → report → follow-up → reset, all working on the deployed link |
| Project README | 10 | Root README (product, problem, solution, pipeline, stack, testing, hosting, limitations, roadmap) + `documentation/` set (overview, features, architecture, testing, deployment, roadmap, hackathon) |

## Repository integrity (brief rules)

- Public repository: https://github.com/myself-umair/Nox-ScamTracer — confirm it is public before submission (the owner controls this; the docs here do not assume it).
- Progressive commits: the repo history shows multiple feature commits; keep pushing in smaller increments before the deadline.
- No secrets in the repo: `.env` is gitignored; WhatsApp auth lives in `nox-whatsapp-bot/private/auth` (gitignored, never committed); `.env.example` contains placeholders only.
- No pre-made templates / old projects: the codebase is original and engine-first.

## Submission checklist

- [x] Project title: **ScamTracer — Nox**
- [x] Theme: **01 — Smart Society & Civic Innovation** (recommended)
- [x] Problem & solution summary (this document + README)
- [x] Live working link: https://scamtracer-nox.vercel.app (no credentials needed)
- [ ] Public GitHub repo link — owner: verify visibility + latest push before submitting
- [ ] Optional: demo video / slide deck — capture the 3-minute judge walkthrough above

## Evidence still worth collecting before submission

- A 60–90s screen recording of the judge walkthrough (console + simulator + report PDF)
- One real-world validation note: run 3–5 actual scam texts received on your own phone through the engine and note the verdicts (honest observations, no invented user feedback)
- Confirm the GitHub repository is public and the README renders with images
