import type { CapacitorConfig } from '@capacitor/cli';
const config: CapacitorConfig = {
  appId: 'ai.phishguard.mobile',
  appName: 'PhishGuard AI',
  webDir: 'www',
  server: {
    // Replace with the deployed HTTPS Vercel origin to load the installed web app.
    // Keep secrets server-side; never place Gemini/Supabase credentials here.
    url: process.env.PHISHGUARD_MOBILE_SERVER || 'https://replace-with-your-vercel-app.vercel.app',
    cleartext: false
  }
};
export default config;
