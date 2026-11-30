# ScamTracer — Roadmap (future goals only)

Everything below is **planned**, not implemented. Current capabilities are documented in [FEATURES.md](FEATURES.md) and the README; nothing on this page should be quoted as an existing feature.

## Advanced threat intelligence

- Multiple live threat-intelligence databases (beyond the labeled mirror + VirusTotal)
- More reputation sources and better cross-source correlation
- Coverage and confidence indicators per source
- More real-time enrichment

## Pakistan-focused scam intelligence

- Deepened pattern coverage for: Easypaisa / JazzCash impersonation, fake payment confirmations, fake bank calls and account-verification scams, OTP and PIN theft, fake parcel delivery and clearance-fee scams, fake job/recruitment scams, investment and crypto fraud, fake government fines, WhatsApp account takeover, SIM-related fraud, local marketplace scams
- Social-engineering detection tuned for Urdu, Roman Urdu and English

## Advanced detection

- Screenshot-based scam detection (image + OCR) — **not implemented today**; explicitly a future goal
- QR-code threat analysis — future goal
- Visual impersonation detection and multimodal investigation
- Improved attachment/document analysis; better file-based reputation analysis where safe and feasible

## SOC engine enhancements

- More advanced correlation and attack-pattern detection
- Incident-style reports
- Improved confidence and evidence presentation; better investigative explanations

## Product improvements

- Better report visualization and case-reference ergonomics
- Accessibility improvements
- More user-friendly follow-up flows
- Broader UX/UI refinement on top of the existing design language

## WhatsApp production hosting

- Dedicated always-on hosting for the real bot (today it is self-hosted on the owner's machine/VPS)
- Monitoring, logging and session management
- A possible future official **Meta Cloud API** integration as a production-grade alternative — roadmap only; nothing Meta-related is configured in this project
