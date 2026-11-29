# Security policy

## Data handling

Submitted text and images are sent to the configured Gemini API only for scans when a server-side key is present. The application does not store the raw submitted content in Supabase or in browser scan history. Browser history stores limited metadata (timestamp, channel, score, verdict, summary snippet) so the UI can render prior scans. Avoid placing sensitive personal information in test samples.

## Secrets

Keep `GEMINI_API_KEY_PRIMARY`, `GEMINI_API_KEY_FALLBACK`, `SUPABASE_SECRET_KEY`, and `RATE_LIMIT_SALT` in `.env.local` or Vercel server-only environment variables. Never commit real keys and never use `NEXT_PUBLIC_` prefixes for them. Rotate a key immediately if it is exposed.

## Reporting

Do not use the scanner to probe targets or access accounts. For a security bug in this project, create a private repository security advisory with a reproducible description and remove all real keys and personal data from the report.
