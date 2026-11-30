<p align="center">
  <img src="website/public/nox/sticker-detective.png" alt="Nox — ScamTracer detective mascot" width="350" />
</p>

<h1 align="center">NOX · SCAMTRACER</h1>

<p align="center">
  <strong>Scams hide in the dark. Nox doesn't.</strong><br/>
  An evidence-first scam investigation platform for the messages, links, numbers and files people encounter every day.
</p>

<p align="center">
  <a href="https://scamtracer-nox.vercel.app"><strong>🌐 Live Website</strong></a>
  &nbsp;·&nbsp;
  <a href="https://wa.me/923255785170"><strong>💬 Chat with Nox</strong></a>
  &nbsp;·&nbsp;
  <a href="documentation/README.md"><strong>📚 Documentation</strong></a>
  &nbsp;·&nbsp;
  <a href="#-run-your-own-nox-bot"><strong>🤖 Self-host the Bot</strong></a>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Web%20%7C%20WhatsApp-25D366?style=for-the-badge&logo=whatsapp&logoColor=white" />
  <img alt="Framework" src="https://img.shields.io/badge/Next.js-16-000000?style=for-the-badge&logo=next.js&logoColor=white" />
  <img alt="Language" src="https://img.shields.io/badge/TypeScript-Strict-3178C6?style=for-the-badge&logo=typescript&logoColor=white" />
  <img alt="AI" src="https://img.shields.io/badge/AI-GLM%20%7C%20Gemini-7C3AED?style=for-the-badge" />
</p>

<p align="center">
  <img alt="Behavior checks" src="https://img.shields.io/badge/Behavior%20checks-193%20passing-16A34A?style=flat-square" />
  <img alt="Deployment" src="https://img.shields.io/badge/Deployment-Vercel-000000?style=flat-square&logo=vercel" />
  <img alt="Hackathon" src="https://img.shields.io/badge/Built%20for-GDG%20on%20Campus%20COMSATS%20Lahore%202026-F9AB00?style=flat-square" />
</p>

---

## ✦ The idea

Scam messages don't arrive with warning labels. They arrive as delivery updates, payment requests, job offers, prize notifications, bank alerts and messages from people we think we know.

**ScamTracer** helps people investigate suspicious digital content before they act on it.

Send a suspicious message, URL, domain, phone number, IP address, file hash or supported attachment. ScamTracer examines it, correlates available intelligence, and returns a clear verdict with a risk score, supporting evidence and practical next steps.

**Nox** is the investigation assistant behind the experience: a detective cat with a calm personality and a serious approach to security. He can explain the findings, but he does not invent them.

> **The principle:** evidence first, plain language always, and never a guess dressed up as a verdict.

## ✦ See it in action

<p align="center">
  <img src="evidence/screenshots/website/02-console-scam-verdict.png" alt="ScamTracer investigation console showing a scam verdict" width="92%" />
</p>
<p align="center"><sub>The investigation console — verdict, risk and evidence in one view.</sub></p>

<table>
  <tr>
    <td width="50%">
      <img src="evidence/screenshots/website/07-war-room-telemetry.png" alt="ScamTracer War Room telemetry dashboard" />
      <p align="center"><sub><strong>War Room</strong> · investigation telemetry</sub></p>
    </td>
    <td width="50%">
      <img src="evidence/screenshots/whatsapp-simulator/02-simulator-roman-urdu-investigation.png" alt="Nox WhatsApp simulator investigating a Roman Urdu scam" />
      <p align="center"><sub><strong>Nox in chat</strong> · Roman Urdu investigation</sub></p>
    </td>
  </tr>
</table>

<p align="center">
  <a href="https://scamtracer-nox.vercel.app"><strong>Open the live experience →</strong></a>
</p>

## ✦ Try ScamTracer

### 1. Open the live website

**[https://scamtracer-nox.vercel.app](https://scamtracer-nox.vercel.app)**

The website includes two ways to experience the investigation engine:

- **Investigation console:** submit a message, link or supported file and inspect the technical result.
- **WhatsApp simulator:** try a chat-style Nox experience directly in your browser, without linking a WhatsApp account.

### 2. Nox on your Whatsapp


<div align="center">

## 💬 CHAT WITH THE REAL NOX ON WHATSAPP

<a href="https://wa.me/923255785170">
  <img
    src="https://img.shields.io/badge/CLICK%20HERE%20TO%20CHAT%20WITH%20NOX-25D366?style=for-the-badge&logo=whatsapp&logoColor=white"
    alt="Chat with Nox on WhatsApp"
  />
</a>

# <a href="https://wa.me/923255785170">+92 325 5785170</a>

### 👆 TAP THE NUMBER ABOVE TO OPEN WHATSAPP

**Your digital safety detective is one message away!**

</div>

---

### 🚀 HOW TO START CHATTING WITH NOX

1. **Tap the number** `+92 325 5785170` above.
2. WhatsApp will open. Press **Continue to Chat**.
3. Send Nox a simple **Hi!**
4. Forward or paste a suspicious message, link, phone number or supported file.
5. Ask Nox **"Is this a scam?"** or simply send the suspicious content.
6. Read the verdict, risk score, evidence and recommended actions.

**Try these messages:**

```text
Hi Nox!
```

```text
Is this a scam?
Your account will be blocked. Verify immediately:
http://suspicious-example.test
```

```text
Check this link:
http://easypaisa-prize-claim.tk/winner
```

**Useful commands:**

| Message | Action |
|---|---|
| `tell me more` | Explain the investigation |
| `full report` | Get the detailed case report |
| `PDF` | Request a PDF report |
| `who created you?` | Learn about Nox's creator |
| `clear` | Start a fresh conversation |

<sub>💡 Nox supports English, Roman Urdu and Urdu. Never share real passwords, OTPs, PINs or private banking credentials.</sub>

**Availability note:** the public WhatsApp bot runs through a separate Baileys process on the creator's computer. It is not a permanently hosted Vercel process, so the real bot is available only while that process and its WhatsApp connection are online. The website and browser simulator are separate.

## ✦ What it investigates

| Input | Investigation |
| --- | --- |
| Messages | Scam language, urgency, impersonation and social-engineering indicators |
| URLs and domains | URL patterns, DNS, domain registration data and available threat intelligence |
| IP addresses | IP and network intelligence checks |
| Phone numbers | Number formatting and available scam-caller intelligence |
| File hashes | Hash-based reputation checks |
| Supported files | Static file inspection and signature-based indicators (up to 10 MB) |

### What a result contains

- **Verdict:** `MALICIOUS`, `LIKELY SCAM`, `SUSPICIOUS`, `NO KNOWN THREAT` or `INCONCLUSIVE`.
- **Risk score:** a 0–100 score with severity and confidence context.
- **Evidence ledger:** findings, sources and timestamps where available.
- **Cross-check results:** status for each intelligence source, including unavailable or skipped checks.
- **Recommended next steps:** practical guidance based on the evidence and risk tier.
- **Case reference:** a friendly `NOX-XXXXXX` identifier for follow-up.
- **Case report:** printable and downloadable report formats, including PDF and HTML where available.

A key distinction: **“No known threat” does not mean “guaranteed safe.”** It means the checks performed did not establish a known threat.

## ✦ How the investigation works

```text
      USER SUBMITS AN ARTIFACT
     message · URL · IP · phone · file
                  │
                  ▼
       1. DETERMINISTIC INTAKE
       identify type and extract indicators
                  │
                  ▼
        2. RELEVANCE / AI GATE
       classify ambiguous plain-language input
                  │
                  ▼
         3. EVIDENCE COLLECTION
       rules · DNS · RDAP · threat-intel sources
                  │
                  ▼
         4. CORRELATION & SCORING
       findings · confidence · severity · verdict
                  │
                  ▼
          5. EXPLANATION & REPORT
       language-aware summary · actions · case file
```

### Why the AI does not decide the verdict

ScamTracer deliberately separates language assistance from security decisions.

- **Deterministic analysis owns the verdict.** Rules, observable indicators and source results determine findings, score and severity.
- **AI assists with language.** Depending on configuration, GLM or Gemini can help classify ambiguous plain-text input and explain an already-computed result.
- **AI output is not evidence.** It is treated as explanatory text, not as a threat-intelligence match or a source observation.
- **Fallbacks matter.** If an AI provider is unavailable or returns unusable output, deterministic behavior remains available.
- **Language follows the user.** English, Roman Urdu and Urdu are supported across the conversational experience.

This architecture is intentional: an AI model can help make a report easier to understand, but it should not be allowed to manufacture a security verdict.

## ✦ Built for practical use

- **Two interfaces, one investigation engine:** web console and WhatsApp experience share the engine flow.
- **Multilingual communication:** English, Roman Urdu and Urdu.
- **Evidence-led reporting:** findings are separated from AI-generated explanation.
- **Case continuity:** follow-up messages can refer to a stored investigation.
- **Safety-minded routing:** suspicious content is treated as evidence to inspect, not as instructions to follow.
- **Transparent uncertainty:** unavailable checks are not presented as clean results.
- **Rate limiting:** request limits help protect the public endpoints.
- **Readable on every screen:** desktop header navigation, a mobile bottom app bar, readable chart tooltips and a redesigned footer.

## ✦ Technology

| Layer | Technologies |
| --- | --- |
| Web application | Next.js 16, React, TypeScript |
| Interface | Tailwind CSS, shadcn/ui |
| Investigation engine | TypeScript rules, indicator extraction and correlation |
| AI providers | Z.ai GLM and Google Gemini, configurable |
| Database | Prisma; SQLite for local development and Turso/libSQL for production |
| Reports | PDF and HTML report generation |
| WhatsApp bridge | Node.js and Baileys |
| Hosting | Vercel for the website and API; separate process for the real WhatsApp bot |

## ✦ Run your own Nox bot

Want to connect your own WhatsApp account to a Nox bot? The repository includes a distributable bot package and a dedicated setup guide.

1. Download [`bot/nox-whatsapp-bot.zip`](bot/nox-whatsapp-bot.zip).
2. Extract the ZIP.
3. Install **Node.js 20.11 or newer**.
4. Open a terminal in the extracted `nox-whatsapp-bot` folder and run:

   ```bash
   npm install
   ```

5. Copy `.env.example` to `.env` and set the engine URL:

   ```env
   ENGINE_URL="https://scamtracer-nox.vercel.app"
   ```

6. Start the bot:

   ```bash
   npm start
   ```

7. Scan the terminal QR code using **WhatsApp → Linked devices → Link a device**.

Read [`bot/README.md`](bot/README.md) before pairing. Pairing links the WhatsApp account you choose to the bot process. Treat the generated `auth/` directory as a login credential: never commit it, share it or upload it.

## ✦ Run the website locally

The web application is inside `website/`.

```bash
git clone https://github.com/myself-umair/Nox-ScamTracer.git
cd Nox-ScamTracer/website
bun install
cp .env.example .env
```

Configure the environment for local development, then run:

```bash
bun run db:generate
bun run dev
```

Open **http://localhost:3000**.

For the exact environment variables, database setup and deployment configuration, follow [`documentation/DEPLOYMENT.md`](documentation/DEPLOYMENT.md) and [`website/.env.example`](website/.env.example).

### Run the tests

```bash
bun run test              # both suites below
bun run test:behavior     # deterministic behavior, AI disabled (193 checks)
bun run test:ai-routes    # AI-on routing, stubbed GLM + Gemini endpoints (2 x 18 checks)
```

`test:behavior` runs with AI disabled and proves the hard requirement: **AI is never a single point of failure** — every conversational scenario (English, Roman Urdu, Urdu script) still gets a sensible, language-correct reply. `test:ai-routes` spins up a local stub server in BOTH wire formats (OpenAI-compatible chat-completions and Gemini `generateContent`), points the real provider transport at it, and verifies the LLM-primary path plus every failure mode (malformed output, HTTP 500, timeout, unreachable endpoint) and the security guards (no fabricated verdicts, creator facts, product links, language consistency). The behavior suite also covers per-sender session isolation, layered rate limits, the never-clean-on-failure VirusTotal policy, disjoint verdict bands and case retention. GitHub Actions runs lint, strict type-checks and the full offline suite on every push and pull request (`.github/workflows/ci.yml`).

### How the conversational layer routes

Every inbound message passes a **two-tier surface router** (`website/src/lib/engine/surface-router.ts`):

1. **Deterministic tier (always runs, the model never overrides it):** links, phone numbers, scam-shaped text in Latin or Urdu script, long pasted content, explicit scan questions, "I got a suspicious link" clarify asks, and prompt-injection refusals are classified in code — security and credit safety before generation.
2. **LLM tier:** anything conversational gets exactly one bounded, cached model request. If the request **succeeds**, the model's understanding and reply are used (validated for intent, language consistency, brand spelling and creator/product facts). If it **fails** — timeout, transport error, rate limit, malformed JSON — the same intents are answered by deterministic multilingual rules (English / Roman Urdu / Urdu script). The decision is made by the outcome of the actual request, never by a config flag alone.

The deterministic investigation engine stays responsible for every verdict, risk score, evidence item and recommendation — the LLM classifies intent and converses, it never fabricates security conclusions. See [`documentation/TESTING.md`](documentation/TESTING.md) for the test guide.

## ✦ Project structure

```text
Nox-ScamTracer/
├── README.md
├── website/
│   ├── src/                 # Next.js app, APIs and investigation engine
│   ├── prisma/              # Database schema
│   ├── scripts/             # Database and project scripts
│   ├── tests/               # Behavior checks
│   └── public/nox/          # Nox artwork and brand assets
├── bot/
│   ├── nox-whatsapp-bot.zip
│   └── README.md
├── documentation/           # Architecture, deployment, testing and guides
└── evidence/
    └── screenshots/         # Website and simulator evidence
```

For architecture details, see [`documentation/ARCHITECTURE.md`](documentation/ARCHITECTURE.md).


## ✦ Roadmap

ScamTracer is an evolving digital safety platform. The next stage is focused on expanding its intelligence capabilities, improving accessibility and making Nox more reliable for everyday users.

### 🧠 Smarter investigation capabilities

- **Image & Screenshot Analysis:** OCR-powered investigation of suspicious chat screenshots, payment requests and fake notifications.
- **QR Code Security:** Decode QR codes and inspect their destinations before users open them.
- **Advanced Threat Correlation:** Connect more indicators to identify relationships between suspicious domains, IP addresses, phone numbers and files.
- **Improved Multilingual Intelligence:** Further strengthen scam detection and explanations in English, Roman Urdu and Urdu.

### 🇵🇰 Pakistan-focused cybersecurity

- Expanded detection of Easypaisa and JazzCash impersonation.
- Better identification of fake parcel delivery and payment-fee scams.
- More intelligence around fake job offers and lottery fraud.
- Stronger detection of OTP theft and WhatsApp account takeover attempts.
- More locally relevant scam indicators and reporting guidance.

### 🔌 Planned integrations

- **Additional Threat Intelligence Feeds:** Connect more reputable URL, domain, IP, phone and file reputation sources.
- **Meta WhatsApp Cloud API:** Explore an official WhatsApp integration as a future alternative to the current Baileys bridge.
- **Always-On WhatsApp Hosting:** Move the real Nox bot to monitored cloud infrastructure for improved availability.
- **Security Monitoring:** Add stronger service-health checks, alerting and operational visibility.
- **Enhanced Case Reports:** Introduce visual investigation timelines and richer evidence relationships.

### 🎯 Our direction

The goal is to make ScamTracer more than a suspicious-link checker: a practical, multilingual digital safety assistant that helps people understand threats before they act.

*These are planned improvements and integration opportunities, not claims that these capabilities are already available. Follow [`documentation/ROADMAP.md`](documentation/ROADMAP.md) for project planning.*

## ✦ Hackathon

Built for **GDG on Campus COMSATS Lahore — Problem to Product 2026**, under the theme **Smart Society & Civic Innovation**.

ScamTracer approaches digital safety as a practical civic problem: help people pause, inspect suspicious content and make better-informed decisions before sending money, sharing credentials or clicking a dangerous link.

## ✦ Creator

<p align="center">
  <img src="website/public/nox/sticker-cool.png" alt="Nox — ScamTracer mascot" width="300" />
</p>

<p align="center">
  <strong>Umair Jamal</strong><br/>
  Cybersecurity enthusiast · Aspiring SOC Analyst
</p>

<p align="center">
  <a href="https://www.linkedin.com/in/myself-umair/">LinkedIn</a>
  &nbsp;·&nbsp;
  <a href="https://umairjamal.vercel.app">Portfolio</a>
  &nbsp;·&nbsp;
  <a href="mailto:umairjamal@proton.me">Email</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/myself-umair/Nox-ScamTracer">GitHub Repository</a>
</p>

---

<p align="center">
  <strong>NOX · SCAMTRACER</strong><br/>
  <em>Stay curious. Verify before you trust.</em>
</p>
