# PhishGuard AI — Setup Guide

## ⚡ Quick Deploy (Vercel — 5 minutes)

### Step 1: Get API Keys

**Anthropic Claude (required for full AI):**
1. Go to https://console.anthropic.com
2. Create an API key
3. Copy it — looks like `sk-ant-api03-...`

**Google Gemini (optional fallback):**
1. Go to https://aistudio.google.com/apikey
2. Create an API key
3. Copy it — looks like `AIza...`

**Supabase (optional — for analytics):**
1. Create project at https://supabase.com
2. Go to Settings → API → copy Project URL and service_role key
3. Run `supabase/migrations/001_init.sql` in SQL Editor

---

### Step 2: Deploy to Vercel

**Option A — GitHub (easiest):**
1. Push this folder to a GitHub repo
2. Go to https://vercel.com → New Project → Import your repo
3. In "Environment Variables" section, add:
   ```
   ANTHROPIC_API_KEY = sk-ant-api03-your-key-here
   RATE_LIMIT_SALT   = any-random-32-char-string-here
   ```
   (Optionally add GEMINI and SUPABASE vars)
4. Click Deploy → your site will be live in 2 minutes ✅

**Option B — Vercel CLI:**
```bash
npm install -g vercel
vercel login
vercel --prod
# Set env vars when prompted, or in Vercel dashboard
```

---

### Step 3: Test the Deployment

Once deployed, visit your URL and:
1. Open the app — dark UI should load instantly
2. Click "Load demo sample" in Email scanner
3. Click "Analyze safely"
4. You should see: Risk gauge → Evidence exhibits → AI thinking feed

---

## 💻 Local Development

```bash
# Install Node.js 20+
# https://nodejs.org

# Install dependencies
npm install

# Create .env.local
cp .env.example .env.local

# Edit .env.local — add your ANTHROPIC_API_KEY
nano .env.local  # or use any text editor

# Start dev server
npm run dev

# Open http://localhost:3000
```

---

## 🔑 Minimum Required Configuration

For the app to use Claude AI (recommended):
```
ANTHROPIC_API_KEY=sk-ant-api03-xxxxxxxx
RATE_LIMIT_SALT=some-random-secret-here
```

Without any keys, the app still works using the built-in rule engine — just less accurate.

---

## 🏗️ What Each Variable Does

| Variable | Effect if Missing |
|---|---|
| `ANTHROPIC_API_KEY` | Falls back to Gemini or rule engine |
| `GEMINI_API_KEY_PRIMARY` | Falls back to rule engine if Claude also missing |
| `SUPABASE_URL + SUPABASE_SECRET_KEY` | Rate limiting uses in-memory (resets on redeploy) |
| `RATE_LIMIT_SALT` | Uses a default salt (less secure) |

---

## 📱 Demo for Hackathon Judges

Run the 60-second demo from PRD Part 7:

1. **0:00** — Open the URL (no login, no install)
2. **0:10** — Email tab → click "Load demo sample" → "Analyze safely"
3. **0:25** — Watch: Risk gauge animates, exhibits appear (EXHIBIT A, B, C)
4. **0:35** — Switch to WhatsApp tab → paste:
   ```
   CONGRATULATIONS! You have won a KBC lucky draw prize. Claim immediately.
   Pay registration fee of ₹500 to unlock. Forward to 10 friends to activate.
   ```
   Click scan → KBC prize + forwarding tactic flagged
5. **0:45** — QR tab → upload any QR image → URL revealed + scanned
6. **0:55** — Human-in-the-loop modal appears for borderline cases
7. **1:00** — Key message: "Works in any browser, zero install needed"

---

*PhishGuard AI v2.0 — Claude-powered edition*
