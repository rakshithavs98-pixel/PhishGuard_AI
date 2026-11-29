# PhishGuard AI 🛡️

**Every scam. Every channel. Caught before you see it.**

PhishGuard AI is an autonomous, multi-channel phishing detection engine powered by dual AI (Claude + Gemini) that scans emails, WhatsApp messages, screenshots, and QR codes — with human-in-the-loop escalation for uncertain cases — and explains every finding in plain English with court-case-style evidence fragments.

---

## ✨ Features

| Feature | Status |
|---|---|
| Email forensics (headers + body) | ✅ |
| WhatsApp / SMS message screening | ✅ |
| Screenshot / image OCR analysis | ✅ Claude Vision |
| QR code / quishing detection | ✅ jsQR (client-side) |
| Claude AI as primary engine | ✅ claude-sonnet-4-6 |
| Gemini AI as fallback engine | ✅ |
| Rule-based fallback (zero keys needed) | ✅ |
| Dual-AI cross-validation | ✅ |
| Human-in-the-loop modal | ✅ |
| Confidence scoring (0–100) | ✅ |
| Evidence exhibit cards (EXHIBIT A/B/C) | ✅ |
| Plain English + analyst mode | ✅ |
| Multilingual (EN / Tamil / Hindi) | ✅ |
| Scan history (localStorage) | ✅ |
| Rate limiting (Supabase + in-memory) | ✅ |
| Supabase scan analytics (optional) | ✅ |
| PWA / installable | ✅ |
| Zero Docker / zero install | ✅ |

---

## 🚀 Quick Start

### Prerequisites
- Node.js ≥ 20.11.0
- An Anthropic API key (from [console.anthropic.com](https://console.anthropic.com))

### Local Development

```bash
# 1. Clone / unzip the project
cd PhishGuardAI

# 2. Install dependencies
npm install

# 3. Configure environment
cp .env.example .env.local
# Edit .env.local — add your ANTHROPIC_API_KEY

# 4. Run dev server
npm run dev
# Open http://localhost:3000
```

### Production Build

```bash
npm run build
npm run start
```

---

## 🔑 Environment Variables

| Variable | Required | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | **Yes** (for AI) | Anthropic Claude API key |
| `ANTHROPIC_MODEL` | No | Model name (default: `claude-sonnet-4-6`) |
| `GEMINI_API_KEY_PRIMARY` | No | Google Gemini API key (fallback) |
| `GEMINI_API_KEY_FALLBACK` | No | Second Gemini key (double fallback) |
| `SUPABASE_URL` | No | Supabase project URL (for analytics) |
| `SUPABASE_SECRET_KEY` | No | Supabase service role key |
| `RATE_LIMIT_SALT` | Recommended | Random secret for rate limit key hashing |

> The app runs with **zero API keys** using the built-in rule engine. Add `ANTHROPIC_API_KEY` for full Claude-powered analysis.

---

## ☁️ Deploy to Vercel (Recommended)

1. Push to GitHub
2. Import project at [vercel.com](https://vercel.com)
3. Add environment variables in **Project Settings → Environment Variables**:
   - `ANTHROPIC_API_KEY` = your key
   - `RATE_LIMIT_SALT` = random 32+ char string
4. Deploy ✅

---

## 🗄️ Database Setup (Optional)

For server-side rate limiting and scan analytics:

1. Create a [Supabase](https://supabase.com) project
2. Open **SQL Editor** and run: `supabase/migrations/001_init.sql`
3. Add `SUPABASE_URL` and `SUPABASE_SECRET_KEY` to environment variables

Without Supabase, rate limiting falls back to in-memory (resets on server restart).

---

## 🏗️ Architecture

```
Browser ──→ Next.js App Router
               ├── /api/scan   (POST)
               │      ├── Validate input (Zod)
               │      ├── Rate limit check
               │      ├── Claude claude-sonnet-4-6 (PRIMARY)
               │      ├── Gemini 2.0 Flash (FALLBACK)
               │      ├── Rule engine (ALWAYS-ON)
               │      └── Cross-validate + merge
               └── /api/health (GET)

Database: Supabase (optional)
  ├── scan_events (analytics only — no content stored)
  └── rate_limit_buckets (server-side rate limiting)
```

---

## 🔒 Privacy

- Original scan content is **never stored** in the database
- Only metadata is saved: scan type, score, confidence, verdict, engine label, timestamp
- API keys are **server-side only** — never sent to the browser
- Scan history stored only in browser localStorage

---

## 📋 Hackathon: Cyber Security Domain — Problem ID020

Built for the Smart India Hackathon / Cyber Security domain problem:
> "Fraudulent emails and links can imitate trusted organizations and trick users into sharing credentials or financial information."

**Competitive advantages over ThePhish:**
- No Docker / 3-service dependency — single URL deployment
- Claude AI + Gemini dual-AI (vs. rule-based taxonomy counting)
- WhatsApp, image, QR scanning (not just email)
- Human-in-the-loop for uncertain cases
- Evidence fragments validated against source text
- Works with zero API keys

---

## 📁 Project Structure

```
src/
├── app/
│   ├── api/
│   │   ├── scan/route.ts      — Main scan endpoint
│   │   └── health/route.ts    — AI engine status
│   ├── globals.css            — All styles (dark theme)
│   ├── layout.tsx             — Root layout + PWA
│   ├── manifest.ts            — PWA manifest
│   └── page.tsx               — Main React UI
├── lib/
│   ├── claude.ts              — Anthropic Claude integration (PRIMARY)
│   ├── gemini.ts              — Google Gemini integration (FALLBACK)
│   ├── rules.ts               — Deterministic rule engine (ALWAYS-ON)
│   ├── scan.ts                — Scan orchestrator + AI merge logic
│   ├── schema.ts              — Zod validation schemas
│   ├── supabase.ts            — Database client
│   ├── rate-limit.ts          — Token bucket rate limiter
│   └── types.ts               — TypeScript type definitions
supabase/
└── migrations/001_init.sql    — Database schema
public/
└── sw.js                      — Service worker (PWA)
```

---

*Built by Nexflow Studio. PhishGuard AI — Hackathon Edition.*
# PhishGuard_AI
