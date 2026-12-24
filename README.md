# ScamShield — AI Scam Message Detector

**Live demo:** https://scamshield-lzmu.onrender.com

Paste any SMS, WhatsApp message, email or job offer. ScamShield scans it for
phishing links, fake-job funnels and fraud pressure tactics, scores the risk
0–100, and explains every red flag in simple words — so you check **before**
you click, pay or share.

Built by **Ayush Kumar** (B.Tech CSE 2027) after seeing fake-job funnels,
referral-link scams and credit-card phishing during his own job hunt.

## What it detects

A dependency-free cybersecurity rule engine (13 pattern checks + URL analysis):

- **Money asks** — registration fee, security deposit, training charge
- **Secret asks** — OTP, UPI PIN, CVV, net-banking password
- **Pressure tactics** — artificial urgency, account-block threats, secrecy demands
- **Fake-job funnels** — WhatsApp/Telegram redirect, off-platform app registration,
  selection without interview, unrealistic salary ($200/hr, weekly cash)
- **Phishing links** — URL shorteners, raw IP links, punycode lookalikes,
  typosquatting domains (`naukrii-jobs.com` vs `naukri.com`, edit-distance checked
  against 19 official brands), suspicious TLDs (.xyz, .top, .click…),
  brand-in-subdomain tricks, HTTP login pages
- **Other fraud** — lottery/prize bait, guaranteed investment returns,
  identity-document harvesting, generic "Dear Candidate" mass mail

Positive signals (official domain links, explicit no-fee statements, structured
interview process, named sender) reduce the score, so genuine messages pass.

Every flag shows severity, a plain-language explanation and the exact evidence
snippet from the message. With a Gemini API key, an AI layer adds scam-type
classification and a simple-words explanation; without one, the rule engine
works fully on its own.

## Architecture

```
scamshield/
├── frontend/          React (Vite) — hero, analyzer, score gauge, flag cards,
│                      history + stats (localStorage), red-flag education
├── backend/
│   ├── server.js      Express API; also serves frontend/dist in production
│   ├── src/rules.js   Rule engine (pure functions, fully unit-tested)
│   ├── src/gemini.js  Optional Gemini explanation layer with graceful fallback
│   ├── src/samples.js 3 built-in demo messages
│   └── tests/         12 node:test cases
└── package.json       Root convenience scripts
```

No database in Phase 1: check history lives in the browser's localStorage,
so no message ever leaves the device except the text sent for analysis.

## API

| Endpoint | Description |
|---|---|
| `GET /api/health` | Service status + whether AI is enabled |
| `GET /api/samples` | Built-in demo messages |
| `POST /api/analyze` | `{ "text": "..." }` → score, verdict, flags, positives, next steps, optional AI explanation |

## Run locally

```bash
npm run install:all          # install backend + frontend deps

# terminal 1 — backend on :5000
npm run dev:backend

# terminal 2 — frontend on :5173 (proxies /api to :5000)
npm run dev:frontend
```

Optional AI layer: copy `backend/.env.example` values into your environment:

```bash
GEMINI_API_KEY=<your free key from aistudio.google.com/apikey>
GEMINI_MODEL=gemini-2.5-flash   # default
```

Production (single service, e.g. Render):

```bash
npm run build   # builds frontend/dist
npm start       # Express serves API + built frontend on $PORT
```

## Tests

```bash
npm test   # 12 rule-engine tests: fake job, bank phishing, genuine invite,
           # typosquatting, shorteners, lottery, investment, evidence checks
```

## Demo script (2 minutes)

1. Click **"Fake job offer with fee"** — score lands in high-risk territory.
   Point at the flags: security deposit, $200/hr, WhatsApp redirect, bit.ly.
   "Every flag quotes the exact words from the message."
2. Click **"Bank phishing SMS"** — OTP ask + `hdfcbank-kyc-verify.xyz`
   lookalike domain caught by typosquatting detection.
3. Click **"Genuine interview invite"** — safe verdict, good signs listed.
   "It does not just flag everything — genuine mail passes."
4. Paste any real suspicious message from your own phone, live.
5. Close on next steps: report at cybercrime.gov.in / 1930.

## Roadmap

- Phase 2: share-to-app on mobile, Telegram bot (forward a message, get a verdict),
  browser extension that flags scam mail in Gmail/LinkedIn
- Phase 3: Android app with SMS/notification scanning — automatic flag, no pasting
- Community scam-pattern database from user reports

