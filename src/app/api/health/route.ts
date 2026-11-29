import {NextResponse} from "next/server";
import {getSupabase} from "@/lib/supabase";
export const dynamic = "force-dynamic";
export async function GET() {
  const db = getSupabase();
  let reachable = false;
  if (db) {
    try {
      const { error } = await db.from("scan_events").select("id", { head: true, count: "exact" }).limit(1);
      reachable = !error;
    } catch { reachable = false; }
  }
  return NextResponse.json({
    status: "ok",
    ruleEngine: true,
    claude: {
      configured: Boolean(process.env.ANTHROPIC_API_KEY?.trim()),
      model: process.env.ANTHROPIC_MODEL || "claude-sonnet-4-6",
      provider: "Anthropic",
    },
    gemini: {
      primaryConfigured: Boolean(process.env.GEMINI_API_KEY_PRIMARY?.trim()),
      fallbackConfigured: Boolean(process.env.GEMINI_API_KEY_FALLBACK?.trim()),
      provider: "Google Gemini",
      model: process.env.GEMINI_MODEL || "gemini-2.0-flash",
    },
    database: {
      configured: Boolean(process.env.SUPABASE_URL && (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY)),
      reachable,
    },
    aiChain: "Claude (primary) → Gemini (fallback) → Rules (always-on)",
    limitations: {
      ruleOnlyWhenAllAIUnavailable: true,
      rawScanContentStored: false,
      urlsFetched: false,
    },
  }, { headers: { "Cache-Control": "no-store" } });
}
