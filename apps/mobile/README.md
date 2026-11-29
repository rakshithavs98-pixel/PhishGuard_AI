# Optional Android wrapper

The repository's PWA is already responsive and installable from a supported mobile browser. This optional Capacitor 8 wrapper is for teams that need an Android Studio project/package around the deployed PWA.

1. Install Node.js 20+ and Android Studio/Android SDK locally.
2. Set `PHISHGUARD_MOBILE_SERVER=https://your-deployed-project.vercel.app` in your shell.
3. From `apps/mobile`, run `npm install`, `npm run add:android` (first time only), `npm run sync`, then `npm run open:android`.
4. Build and sign the Android app in Android Studio.

This source bundle does not claim to contain a prebuilt or signed APK. The app must be pointed at your own deployed HTTPS origin. Do not put API keys in the mobile wrapper. Since the wrapper loads a hosted PWA, a connection is required for scanning; rule-only fallback remains available while the website itself is loaded, but a cold-start offline native shell is not bundled.
