/**
 * PhishGuard AI — Scan Orchestrator
 * AI Fallback Chain:
 *   1. Claude claude-sonnet-4-6 (Anthropic) — Primary
 *   2. Gemini API                            — Secondary fallback
 *   3. Rule engine (always works)            — Final fallback
 *
 * Cross-validation: when Claude + Gemini both succeed and disagree by >20 pts,
 * confidence is capped and human review is forced.
 */

import type { AnalysisResult, ScanType, Verdict } from "./types";
import type { ScanRequest } from "./schema";
import { analyzeWithGemini } from "./gemini";
import { analyzeWithClaude } from "./claude";
import { combineResults, runRuleEngine, validateEvidenceFragments } from "./rules";
import { getSupabase } from "./supabase";

function verdict(s: number): Verdict {
  return s <= 25 ? "safe" : s <= 50 ? "suspicious" : s <= 75 ? "dangerous" : "phishing";
}

/**
 * Merge Claude result with Gemini result via weighted average.
 * Claude contributes 60%, Gemini 40% (Claude has richer reasoning + vision).
 */
function mergeAIResults(
  claudeResult: AnalysisResult,
  geminiResult: AnalysisResult,
  ruleResult: AnalysisResult,
  source: string
): AnalysisResult {
  const scoreDiff = Math.abs(claudeResult.risk_score - geminiResult.risk_score);
  const disagreement = scoreDiff > 20;

  // Weighted blend: Claude 60%, Gemini 40%
  const blendedScore = Math.round(claudeResult.risk_score * 0.60 + geminiResult.risk_score * 0.40);
  // Rule engine booster: if rules flag very high, don't dilute
  const combinedScore = Math.min(100, ruleResult.risk_score >= 70
    ? Math.max(ruleResult.risk_score, blendedScore)
    : blendedScore);

  const blendedVerdict = verdict(combinedScore);

  // Merge exhibits, deduplicate
  const seen = new Set<string>();
  const validGeminiExhibits = validateEvidenceFragments(geminiResult.exhibits, source);
  const allExhibits = [...ruleResult.exhibits, ...claudeResult.exhibits, ...validGeminiExhibits]
    .filter((e) => {
      const key = `${e.title.toLowerCase()}|${e.fragment.slice(0, 60).toLowerCase()}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(0, 12)
    .map((e, i) => ({ ...e, id: String.fromCharCode(65 + i) }));

  const blendedConfidence = Math.min(95, Math.round(
    claudeResult.confidence * 0.60 + geminiResult.confidence * 0.40
  ));

  const finalConfidence = disagreement
    ? Math.min(blendedConfidence, 70) // cap if AIs disagree
    : blendedConfidence;

  const needsHumanReview =
    disagreement ||
    finalConfidence < 80 ||
    (combinedScore >= 26 && combinedScore <= 74);

  const humanReviewReason = disagreement
    ? `Claude scored ${claudeResult.risk_score} and Gemini scored ${geminiResult.risk_score} — they disagree by ${scoreDiff} points. Human review recommended.`
    : geminiResult.human_review_reason || claudeResult.human_review_reason || "";

  return {
    risk_score: combinedScore,
    confidence: finalConfidence,
    verdict: blendedVerdict,
    needs_human_review: needsHumanReview,
    human_review_reason: humanReviewReason,
    exhibits: allExhibits,
    thinking_steps: [
      "Input validated and sanitized",
      "Rule engine evaluated deterministic signals",
      `Claude AI analysis: risk=${claudeResult.risk_score} confidence=${claudeResult.confidence}%`,
      `Gemini AI analysis: risk=${geminiResult.risk_score} confidence=${geminiResult.confidence}%`,
      disagreement
        ? `AIs disagree by ${scoreDiff} pts — confidence capped, human review forced`
        : `AIs agree within ${scoreDiff} pts — confidence boosted`,
      `Final blended risk: ${combinedScore}/100, verdict: ${blendedVerdict}`,
      "Evidence fragments validated against source text",
    ],
    simple_summary: `Dual-AI analysis complete. ${claudeResult.simple_summary}`,
    technical_summary: [
      claudeResult.technical_summary ?? "",
      geminiResult.technical_summary ?? "",
      ruleResult.technical_summary ?? "",
      `Claude score ${claudeResult.risk_score}; Gemini score ${geminiResult.risk_score}; Rule score ${ruleResult.risk_score}; Combined: ${combinedScore}.`,
    ].filter(Boolean).join("\n"),
    what_to_do: claudeResult.what_to_do?.length ? claudeResult.what_to_do : geminiResult.what_to_do,
    target_brand: claudeResult.target_brand || geminiResult.target_brand || "none",
    attack_type: claudeResult.attack_type || geminiResult.attack_type || "none",
    engine_used: ["Claude AI", "Gemini AI", "Rules"],
    timestamp: new Date().toISOString(),
  };
}

export async function executeScan(input: ScanRequest): Promise<AnalysisResult> {
  const content = input.content.replace(/\u0000/g, "").slice(0, 50_000);
  const clean = { ...input, content };

  // Always run rule engine (synchronous, no API needed)
  const ruleText = input.image
    ? `${content}\n[Image uploaded: ${input.image.mimeType}; visual analysis requires AI.]`
    : content;
  const rule = runRuleEngine(ruleText, input.type as ScanType);

  // Run Claude and Gemini in parallel for speed
  const [claudeAttempt, geminiAttempt] = await Promise.all([
    analyzeWithClaude(clean),
    analyzeWithGemini(clean),
  ]);

  let result: AnalysisResult;

  // ── Case 1: Both AIs succeeded → dual-AI cross-validation ──────────────────
  if (claudeAttempt.ok && claudeAttempt.data && geminiAttempt.ok && geminiAttempt.data && content) {
    const geminiAI = {
      ...geminiAttempt.data,
      exhibits: validateEvidenceFragments(geminiAttempt.data.exhibits, content),
    };
    result = mergeAIResults(claudeAttempt.data as AnalysisResult, geminiAI as AnalysisResult, rule, content);
    result.engine_used = [
      "Claude AI · primary",
      geminiAttempt.keySlot === "fallback" ? "Gemini · fallback key" : "Gemini · primary key",
      "Rules",
    ];
  }

  // ── Case 2: Only Claude succeeded ──────────────────────────────────────────
  else if (claudeAttempt.ok && claudeAttempt.data && content) {
    result = combineResults(rule, {
      risk_score: claudeAttempt.data.risk_score,
      confidence: claudeAttempt.data.confidence,
      verdict: claudeAttempt.data.verdict,
      needs_human_review: claudeAttempt.data.needs_human_review,
      human_review_reason: claudeAttempt.data.human_review_reason,
      exhibits: claudeAttempt.data.exhibits,
      simple_summary: claudeAttempt.data.simple_summary,
      technical_summary: claudeAttempt.data.technical_summary,
      what_to_do: claudeAttempt.data.what_to_do,
      target_brand: claudeAttempt.data.target_brand,
      attack_type: claudeAttempt.data.attack_type,
    }, "Claude AI", content);
  }

  // ── Case 3: Only Gemini succeeded ──────────────────────────────────────────
  else if (geminiAttempt.ok && geminiAttempt.data && content) {
    const ai = {
      ...geminiAttempt.data,
      exhibits: validateEvidenceFragments(geminiAttempt.data.exhibits, content),
    };
    result = combineResults(
      rule,
      ai,
      geminiAttempt.keySlot === "fallback" ? "Gemini · fallback key" : "Gemini · primary key",
      content
    );
  }

  // ── Case 4: Image-only with Claude (native vision) ─────────────────────────
  else if (claudeAttempt.ok && claudeAttempt.data && input.image && !content) {
    const a = claudeAttempt.data;
    result = {
      risk_score: a.risk_score,
      confidence: Math.min(85, a.confidence),
      verdict: verdict(a.risk_score),
      needs_human_review: true,
      human_review_reason: "Image findings need a human to verify extracted content and context.",
      exhibits: a.exhibits ?? [],
      thinking_steps: [
        "Image MIME validated",
        "Image sent to Claude Vision (native multimodal support)",
        "Structured response validated",
        "Human review required for visual evidence",
      ],
      simple_summary: a.simple_summary,
      technical_summary: a.technical_summary ?? "Claude Vision assessment; review the extracted text and URLs manually.",
      what_to_do: a.what_to_do?.length ? a.what_to_do : rule.what_to_do,
      target_brand: a.target_brand,
      attack_type: a.attack_type,
      engine_used: ["Claude AI · Vision", "Rules"],
    };
  }

  // ── Case 5: Image-only with Gemini (Claude unavailable) ────────────────────
  else if (geminiAttempt.ok && geminiAttempt.data && input.image && !content) {
    const a = geminiAttempt.data;
    result = {
      risk_score: a.risk_score,
      confidence: Math.min(80, a.confidence),
      verdict: verdict(a.risk_score),
      needs_human_review: true,
      human_review_reason: "Claude unavailable; image analyzed via Gemini. Human review recommended.",
      exhibits: [],
      thinking_steps: [
        "Image MIME validated",
        "Claude unavailable — sent to Gemini Vision",
        "Structured response validated",
        "Human review required for visual evidence",
      ],
      simple_summary: a.simple_summary,
      technical_summary: a.technical_summary ?? "Gemini visual assessment; Claude was unavailable.",
      what_to_do: a.what_to_do?.length ? a.what_to_do : rule.what_to_do,
      target_brand: a.target_brand,
      attack_type: a.attack_type,
      engine_used: [geminiAttempt.keySlot === "fallback" ? "Gemini fallback key" : "Gemini primary key", "Rules"],
    };
  }

  // ── Case 6: All AIs failed → rule engine only ──────────────────────────────
  else {
    result = rule;
    const reasons = [
      claudeAttempt.ok === false ? `Claude: ${claudeAttempt.errorMessage ?? "failed"}` : null,
      geminiAttempt.ok === false ? `Gemini: ${geminiAttempt.errorMessage ?? "failed"}` : null,
    ].filter(Boolean);
    result.thinking_steps.push(
      ...(reasons as string[]),
      "All AI engines unavailable — local rule engine used"
    );
    result.simple_summary += " All AI services were unavailable. This is a limited rule-only result.";
    result.needs_human_review = true;
    result.human_review_reason = "Rule-engine-only result has limited confidence. Re-run when AI services are available.";
  }

  result.timestamp = new Date().toISOString();
  await record(input.type as ScanType, result);
  return result;
}

async function record(type: ScanType, r: AnalysisResult) {
  const db = getSupabase();
  if (!db) return;
  try {
    await db.from("scan_events").insert({
      scan_type: type,
      risk_score: r.risk_score,
      confidence: r.confidence,
      verdict: r.verdict,
      engine_used: r.engine_used.join(" + "),
    });
  } catch {
    /* persistence must not break scan */
  }
}
