# ScamTracer — Project Overview

**Product:** Nox — ScamTracer 
**Live website:** https://scamtracer-nox.vercel.app  
**Repository:** https://github.com/myself-umair/Nox-ScamTracer  
**Domain:** Cybersecurity · scam and suspicious-content investigation  
**Built for:** GDG on Campus COMSATS Lahore — Problem to Product 2026

## Problem

Scam messages often arrive through channels people already trust, especially messaging apps. Users may receive fake account alerts, payment demands, OTP requests, parcel-fee messages, impersonation attempts, suspicious links or fraudulent job/prize offers. Many users do not have a convenient way to assess these messages without interacting with the sender or relying on the message's own contact details.

## Product concept

ScamTracer provides one investigation engine through two user-facing surfaces:

1. **Web console** — submit a message, link or supported file, review the verdict and evidence, and open a technical case report.
2. **Nox WhatsApp experience** — interact through a website simulator or the separately hosted Baileys bridge connected to the same `/api/whatsapp` engine flow.

The simulator does not require WhatsApp pairing. The real bot does: it runs as a separate process and requires a linked-device session.

## Investigation flow

```text
User submits content
       ↓
Input parsing and routing
       ↓
AI intake assistance for eligible ambiguous plain text
       ↓
Deterministic heuristics + supported live/intel checks
       ↓
Deterministic correlation, verdict and risk score
       ↓
Optional AI explanation + deterministic recommended action
       ↓
Persisted case and report/follow-up options
```

## Current capabilities

According to the current feature documentation and implementation:

- Inputs include messages, URLs/domains, IP addresses, phone numbers, file hashes and supported files up to 10 MB.
- Results include verdict, risk score, evidence/findings, check statuses, intelligence results and recommended next steps.
- Reports are available through the web interface in supported formats, including PDF and HTML.
- WhatsApp-style follow-ups include details, full report and PDF flows.
- Conversation language handling supports English, Roman Urdu and Urdu script.
- Prisma persistence stores investigation cases and per-sender session records.
- Local development uses SQLite; production deployment is configured for Turso/libSQL.

## AI boundaries

AI is an assistive layer, not the verdict authority. It can classify eligible ambiguous text and produce a plain-language explanation of an already-computed result. Deterministic code controls verdicts, risk scores, findings, evidence and recommended actions. AI failures should lead to deterministic fallback behavior.

The `/api/status` endpoint reports provider configuration and credential presence; it does not itself prove that a live model request succeeds.

## Limitations

ScamTracer is an assistive tool, not a guarantee of safety, legal determination or replacement for verified bank/security channels. A missing intelligence match does not prove that content is safe. Some sources may be mirrors or unavailable for a particular scan. The feature documentation should be treated as the source of truth for currently supported file types and unsupported image/QR/audio/video analysis.
