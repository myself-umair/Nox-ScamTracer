# Evidence Index — ScamTracer / Nox

This folder contains **authentic proof** captured from the real product. Nothing here is fabricated or mocked. Each item lists what it shows and where it was captured.

**Legend:** `deployed` = captured from https://scamtracer-nox.vercel.app · `local` = captured from the same application running locally (identical engine/UI), used where Vercel's ephemeral storage makes a stateful view unreliable (noted per item).

## Screenshots — `screenshots/website/`

| File | What it proves | Source |
| --- | --- | --- |
| `01-homepage-desktop.png` | Full homepage: hero + Nox branding, stats (11 threat databases, 70+ AV engines, 4 artifact types), console, WhatsApp bot section, War Room, creator | deployed, 1440×900 |
| `02-console-scam-verdict.png` | Real investigation of the `Phishing bait` sample: **LIKELY SCAM**, risk 82/100, case `#dgQBojTtuy6VH3`, 8 databases queried, threat radar, severity HIGH / confidence HIGH | deployed |
| `03-console-evidence-ledger.png` | Evidence area: Nox verdict quote, "WHAT TO DO NOW" recommendation, and the DATABASE CROSS-CHECK grid showing honest statuses (`ERR — lookup failed — not reported as clean`, `CLEAN — cached intel mirror…`) | deployed |
| `04-case-report-modal.png` | Full technical case file `NOX-F0NQLK` (LIKELY SCAM, engine scamtracer-2.1): recommended action, risk score 84, confidence HIGH, databases "8 · 1 hit", Open in tab / Print / Download PDF / Download HTML | **local** — on the deployed site this modal failed across Vercel warm instances (ephemeral SQLite limitation, documented); the same UI is shown here from the local instance |
| `06-console-clean-verdict.png` | `Clean message` sample: **INCONCLUSIVE**, risk 29/100, 0 findings, severity INFO — the engine does not cry wolf on ordinary chat | deployed |
| `07-war-room-telemetry.png` | War Room with live telemetry: TELEMETRY SYNCED, 11 databases on retainer, 109 cases investigated, 30 threats caught, 72% clean-pass rate, 14-day activity chart, verdict-distribution donut | **local** (deployed instance showed the documented "Telemetry is offline" state at capture time) |
| `08-war-room-case-files.png` | War Room detail: intel grid and Recent Case Files list with friendly refs and relative timestamps | local |
| `09-homepage-mobile.png` | Mobile responsive hero (375×812) | deployed |
| `10-previous-round-console.png` | Console overview from the previous verification round | earlier verification round |
| `11-previous-round-war-room.png` | War Room from the previous verification round | earlier verification round |
| `12-previous-round-report-modal.png` | Report modal (desktop 1024 px) from the previous verification round | earlier verification round |

## Screenshots — `screenshots/whatsapp-simulator/`

| File | What it proves | Source |
| --- | --- | --- |
| `01-simulator-greeting-roman-urdu.png` | `salam` → Roman-Urdu introduction from the live engine ("Hello! Main Nox hoon, ScamTracer ka AI investigation assistant…") | local |
| `02-simulator-roman-urdu-investigation.png` | Roman-Urdu scam investigated: **SUSPICIOUS 46/100**, "No database hits — heuristics only", Case `NOX-HHDNTL`, verdict text in Roman Urdu ("Hoshiyar raho, kaufzada nahi."), follow-up chips visible | local |
| `03-simulator-followup-details.png` | `Tell me more` → expanded recommended action in Roman Urdu from the stored case | local |
| `04-simulator-reset-command.png` | `clear` → "Naya session shuru ho gaya. Aap ki saved investigations mehfooz hain…" (reset confirmation; saved cases untouched) | local |
| `05-simulator-mobile.png` | Simulator section at mobile width (375×812) | deployed |
| `06-previous-round-simulator.png` | Simulator overview from the previous verification round | earlier verification round |

## Screen recordings — `screen-recordings/`

| File | What it proves | Source |
| --- | --- | --- |
| `website/website-investigation-walkthrough.webm` | Real-time console investigation (sample → pipeline → verdict → evidence) | local, 1024×640, 30 fps |
| `simulator/simulator-investigation-walkthrough.webm` | Real-time simulator conversation (scam sample → verdict → `Tell me more` → `Full report`) | local, 1024×640, 30 fps |
| `whatsapp-bot/whatsapp-bot-investigation-walkthrough.mp4` | WhatsApp bot & user conversation (scam sample → verdict → `Tell me more` → `Full report`) | local, 1024×640, 30 fps |

## ⚠️ WHAT THE CREATOR MUST CAPTURE PERSONALLY (cannot be faked or automated)

The real WhatsApp bot runs on **your** phone and **your** paired account — no one else can capture this proof. Put the files in `screen-recordings/whatsapp-bot/` and `screenshots/` (create a `whatsapp-bot/` screenshots subfolder if you like):

### Real WhatsApp bot — screenshots
- [ ] Screenshot: your phone's WhatsApp chat with **Nox (+92 325 5785170)** showing the greeting exchange (`Hi` → Nox intro)
- [ ] Screenshot: a suspicious message you send → Nox's "running the investigation…" reply
- [ ] Screenshot: the verdict message with case ref `NOX-XXXXXX` and risk score
- [ ] Screenshot: `tell me more` follow-up in the same chat
- [ ] Screenshot: `full report` reply
- [ ] Screenshot: `PDF` → the PDF case file arriving as a WhatsApp document
- [ ] Screenshot: `clear` → reset confirmation message
- [ ] Screenshot: an English conversation AND a Roman-Urdu conversation (language behavior proof)

### Real WhatsApp bot — screen recordings
- [ ] Short recording (30–60 s): sending a message to Nox and receiving the investigation
- [ ] Short recording: the follow-up/report interaction (`tell me more` → `full report` or `PDF`)

### Optional (website)
- [ ] A longer screen recording (60–90 s) of the full judge walkthrough: console investigation → report modal → PDF download → simulator → War Room
- [ ] Any real scam message you have personally received (privacy-blurred) investigated on the deployed console — an honest real-world validation note

**Keep real WhatsApp proof separate from simulator evidence** — judges will value the distinction, and the README already documents the difference.
