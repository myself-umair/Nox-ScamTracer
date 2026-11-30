<p align="center"><img src="../website/public/nox/sticker-victory.png" alt="Nox sticker" width="400" /></p>

<h1 align="center">Nox · ScamTracer — WhatsApp Bot</h1>

<p align="center">Create and run your <strong>own Nox WhatsApp bot</strong> in about 10 minutes.<br/>
No Meta dashboard, no tokens, no webhooks — just a QR scan.</p>

---

## What you are downloading

[`nox-whatsapp-bot.zip`](nox-whatsapp-bot.zip) is the complete, verified distribution of the **Nox WhatsApp bridge** (v1.3) — a small Node.js service built on the [Baileys](https://github.com/WhiskeySockets/Baileys) multi-device library with exactly two runtime dependencies (`@whiskeysockets/baileys`, `qrcode-terminal`).

When it runs, it pairs with a WhatsApp account by QR code and bridges every message to the **same ScamTracer engine the website uses**:

```
WhatsApp ⇄ bridge process ⇄ ENGINE_URL /api/whatsapp ⇄ investigation engine ⇄ reply (text or PDF)
```

**What your bot can do (identical brain to the public bot):**
- Investigate suspicious messages, links, phone numbers, IP addresses, file hashes and documents (≤ 10 MB)
- Answer identity/creator/project questions from stored facts — never improvised
- Reply in English, Roman Urdu or Urdu script — language remembered per chat
- Follow-ups with memory: `tell me more`, `full report`, `PDF bana do`, `report NOX-XXXXXX`
- Fresh sessions on demand: `clear` / `reset` / `start over` / `new chat` (saved investigations are never deleted) + automatic reset after 5 minutes of silence
- Real branded PDF case files delivered as WhatsApp documents
- Reliability extras: duplicate-message de-dup, per-chat rate limit, exponential reconnect backoff, engine health probe at boot

---

## Setup — verified step by step

### 0 · Requirements

- **Node.js 20.11 or newer** (`node -v` to check) — on Windows, macOS or Linux
- A WhatsApp account you will pair (see the warning below)
- Internet access, plus the ScamTracer engine URL (the public one, or your own)

### 1 · Download & extract

Download **`nox-whatsapp-bot.zip`** from the `bot/` folder of this repository and extract it. You get:

```
nox-whatsapp-bot/
├─ index.js          ← the bridge service
├─ package.json
├─ .env.example      ← copy to .env
├─ .gitignore
├─ bun.lock
└─ README.md
```

### 2 · Install dependencies

```bash
cd nox-whatsapp-bot
npm install        # or: bun install
```

### 3 · Configure `.env`

```bash
cp .env.example .env
```

Edit `.env`:

| Variable | Default | What to set |
| --- | --- | --- |
| `ENGINE_URL` | `https://scamtracer-nox.vercel.app` | **The ScamTracer engine/website URL.** Keep the deployed URL for production; use `http://localhost:3000` if you also run the website locally. |
| `ALLOW_GROUPS` | `off` | Set `on` to let Nox respond in group chats when mentioned. |
| `RATE_LIMIT` | `15` | Per-chat message budget per 5 minutes before Nox asks for a breather. |
| `PORT` | `3030` | Local health-check HTTP port. |

### 4 · Start the bot

```bash
npm start           # or: node index.js
```

### 5 · Scan the pairing QR

A QR code appears in the terminal. On your phone open **WhatsApp → Settings → Linked devices → Link a device** and scan it.

### 6 · Understand what pairing means

> ⚠️ **Important:** when you scan the QR, **your own WhatsApp account becomes the bot account for this installation.** The bridge runs as a *linked device* on that account — exactly like WhatsApp Web does. It can read messages sent to that account and reply as it. Pair an account you are comfortable dedicating to Nox (many people pair a secondary number for bots).
>
> Your pairing session is stored locally in `nox-whatsapp-bot/auth/` (created on first run). That folder **is the WhatsApp login** — never commit it, copy it, or share it. Only re-scan if you delete it or revoke the linked device.

### 7 · Send a test message

From another phone (or ask a friend), message the paired number:

```
Hi
```

Nox greets you and explains what he can check. Then try:

```
Is this a scam? Your account will be suspended within 24 hours.
Verify at http://paypal-secure-login.tk/verify or lose access.
```

You will receive a verdict with the case reference (`NOX-XXXXXX`), then you can reply `tell me more`, `full report`, or `PDF`.

### 8 · Keep it running (optional — always-on hosting)

Any cheap always-on Linux box works (VPS, old laptop, Raspberry Pi). Two verified options are documented in the bot's own README inside the ZIP:

**systemd (recommended)**

```ini
# /etc/systemd/system/nox-bot.service
[Unit]
Description=Nox ScamTracer WhatsApp bot
After=network-online.target

[Service]
Type=simple
User=you
WorkingDirectory=/opt/nox-whatsapp-bot
ExecStart=/usr/bin/node index.js
Restart=always
RestartSec=10
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now nox-bot
journalctl -u nox-bot -f     # watch the logs
```

**pm2 alternative**

```bash
npm i -g pm2
pm2 start index.js --name nox-bot
pm2 save && pm2 startup
```

Health check: `GET http://localhost:3030` → uptime + handled count.

---

## Honest limitations

- The bridge needs its host process running — if your computer sleeps, the bot is offline.
- This is a *linked-device* bridge (Baileys), not an official Meta business integration. Meta Cloud API is a **future roadmap item** — nothing Meta-related is configured here.
- The bridge forwards files it can download (≤ 10 MB). The optional Meta webhook path does not fetch media and says so plainly.
- The engine the bot talks to decides verdicts deterministically; the bridge never invents results. If the engine is unreachable at boot, the bot starts anyway and tells users the engine is down instead of pretending an investigation ran.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| No QR appears | Delete `auth/` and restart; make sure the terminal window is wide enough. |
| `Invalid session` / logged out | Delete `auth/`, restart, re-scan. |
| Bot online but every reply says the engine is down | Check `ENGINE_URL` in `.env` — test it in a browser (should load the website). |
| Messages from groups ignored | Expected with `ALLOW_GROUPS=off`; set `on` and mention Nox. |
