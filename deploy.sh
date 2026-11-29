#!/usr/bin/env bash
# PhishGuard AI — Deploy Helper
# Usage: ./deploy.sh [vercel|railway|local]

set -e
PLATFORM=${1:-local}

echo "🛡️  PhishGuard AI — Deploy Script"
echo "=================================="

case "$PLATFORM" in
  vercel)
    echo "📦 Deploying to Vercel..."
    echo ""
    echo "Prerequisites:"
    echo "  1. Install Vercel CLI: npm i -g vercel"
    echo "  2. Login: vercel login"
    echo ""
    echo "Required environment variables (set in Vercel dashboard):"
    echo "  ANTHROPIC_API_KEY    — Anthropic Claude key (primary AI)"
    echo "  RATE_LIMIT_SALT      — Random 32+ char string"
    echo ""
    echo "Optional:"
    echo "  GEMINI_API_KEY_PRIMARY  — Google Gemini key (fallback AI)"
    echo "  SUPABASE_URL            — Supabase project URL"
    echo "  SUPABASE_SECRET_KEY     — Supabase service role key"
    echo ""
    read -p "Continue with vercel deploy? [y/N] " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
      vercel --prod
    fi
    ;;

  railway)
    echo "🚂 Deploying to Railway..."
    echo ""
    echo "Set these env vars in Railway dashboard before deploying:"
    echo "  ANTHROPIC_API_KEY"
    echo "  RATE_LIMIT_SALT"
    echo ""
    echo "Run: railway up"
    ;;

  local)
    echo "💻 Local development..."
    if [ ! -f ".env.local" ]; then
      cp .env.example .env.local
      echo "✅ Created .env.local from .env.example"
      echo "⚠️  Edit .env.local and add your ANTHROPIC_API_KEY"
    fi
    npm run dev
    ;;

  *)
    echo "Usage: ./deploy.sh [vercel|railway|local]"
    exit 1
    ;;
esac
