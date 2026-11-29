/**
 * PhishGuard AI — HuggingFace Inference API Engine
 * Uses free-tier HuggingFace models for phishing detection.
 *
 * Strategy:
 *  1. Zero-shot classification  → facebook/bart-large-mnli
 *  2. Text classification       → mrm8488/bert-tiny-finetuned-sms-spam-detection (spam signal)
 *  3. NLI / entailment          → cross-encoder/nli-deberta-v3-small
 *  Combine signals → structured AnalysisResult
 */

import type { AnalysisResult, Exhibit, ScanType } from "./types";

const HF_API = "https://api-inference.huggingface.co/models";

// ── Free-tier models ────────────────────────────────────────────────────────
const MODELS = {
  zeroShot: "facebook/bart-large-mnli",           // Zero-shot classification
  spamDetect: "mrm8488/bert-tiny-finetuned-sms-spam-detection", // Spam / HAM
  sentiment: "distilbert-base-uncased-finetuned-sst-2-english",  // Urgency proxy
} as const;

// ── Phishing label taxonomy ─────────────────────────────────────────────────
const PHISHING_LABELS = [
  "phishing attempt",
  "financial scam",
  "credential theft",
  "prize lottery fraud",
  "investment fraud",
  "job scam",
  "urgent security alert",
  "legitimate message",
];

// ── Helper types ─────────────────────────────────────────────────────────────
interface HFZeroShotResult {
  labels: string[];
  scores: number[];
  sequence: string;
}

interface HFClassifyResult {
  label: string;
  score: number;
}

interface HFErrorResult {
  error?: string;
  estimated_time?: number;
}

// ── Core request helper ──────────────────────────────────────────────────────
async function hfPost<T>(
  model: string,
  payload: Record<string, unknown>,
  apiKey: string,
  timeoutMs = 15_000
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${HF_API}/${model}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
      cache: "no-store",
    });
    const body = (await res.json()) as T & HFErrorResult;
    if (!res.ok) {
      const msg = (body as HFErrorResult).error ?? `HTTP ${res.status}`;
      throw new Error(`HuggingFace ${model}: ${msg}`);
    }
    return body;
  } finally {
    clearTimeout(timer);
  }
}

// ── Build a structured AnalysisResult from HF signals ───────────────────────
function buildResult(
  zeroShot: HFZeroShotResult | null,
  spamLabel: string | null,
  sentimentLabel: string | null,
  rawInput: string,
  scanType: ScanType
): AnalysisResult {
  const exhibits: Exhibit[] = [];
  let riskScore = 0;
  const thinkingSteps: string[] = ["HuggingFace multi-model pipeline started"];

  // ── Signal 1: Zero-shot phishing classification ────────────────────────────
  if (zeroShot) {
    thinkingSteps.push("Zero-shot classification completed (bart-large-mnli)");
    const labelMap = new Map<string, number>();
    zeroShot.labels.forEach((l, i) => labelMap.set(l, zeroShot.scores[i] ?? 0));

    const phishingScore = labelMap.get("phishing attempt") ?? 0;
    const scamScore = labelMap.get("financial scam") ?? 0;
    const credentialScore = labelMap.get("credential theft") ?? 0;
    const prizeScore = labelMap.get("prize lottery fraud") ?? 0;
    const investScore = labelMap.get("investment fraud") ?? 0;
    const jobScore = labelMap.get("job scam") ?? 0;
    const urgentScore = labelMap.get("urgent security alert") ?? 0;
    const legitimateScore = labelMap.get("legitimate message") ?? 0;

    const topMalicious = Math.max(phishingScore, scamScore, credentialScore, prizeScore, investScore, jobScore, urgentScore);

    // Convert probability to risk points (scale 0-60 from this signal)
    const zeroShotRisk = Math.round(topMalicious * 60);
    riskScore += zeroShotRisk;

    if (topMalicious > 0.25) {
      const topLabel = zeroShot.labels[0] ?? "unknown";
      const topScore = zeroShot.scores[0] ?? 0;

      // Find a relevant fragment from the input
      const fragment = extractFragment(rawInput, topLabel) ?? rawInput.slice(0, 120);

      exhibits.push({
        id: "A",
        title: `AI Classification: ${topLabel}`,
        fragment: fragment.slice(0, 200),
        context: fragment.slice(0, 200),
        technique: "Zero-shot NLI classification",
        explanation_simple: `The AI classified this as "${topLabel}" with ${Math.round(topScore * 100)}% confidence. ${getLabelExplanation(topLabel)}`,
        explanation_technical: `Model: facebook/bart-large-mnli. Top label: "${topLabel}" score=${topScore.toFixed(3)}. Legitimate score=${legitimateScore.toFixed(3)}. Risk delta=${(topMalicious - legitimateScore).toFixed(3)}.`,
        risk_weight: Math.min(40, zeroShotRisk),
        signal_type: "language",
      });
    }

    // Financial scam
    if (scamScore > 0.3) {
      const frag = extractFragment(rawInput, "money payment fee") ?? rawInput.slice(0, 100);
      exhibits.push({
        id: "B",
        title: "Financial Scam Indicator",
        fragment: frag.slice(0, 200),
        context: frag.slice(0, 200),
        technique: "Zero-shot financial scam detection",
        explanation_simple: `The AI detected financial scam patterns with ${Math.round(scamScore * 100)}% confidence.`,
        explanation_technical: `financial_scam score=${scamScore.toFixed(3)}.`,
        risk_weight: Math.round(scamScore * 25),
        signal_type: "language",
      });
      riskScore += Math.round(scamScore * 15);
    }

    // Prize lottery
    if (prizeScore > 0.3) {
      const frag = extractFragment(rawInput, "won prize lottery claim congratulations") ?? rawInput.slice(0, 100);
      exhibits.push({
        id: exhibits.length === 0 ? "B" : String.fromCharCode(65 + exhibits.length),
        title: "Prize / Lottery Lure",
        fragment: frag.slice(0, 200),
        context: frag.slice(0, 200),
        technique: "Zero-shot lottery fraud detection",
        explanation_simple: `Lottery/prize scam pattern detected (${Math.round(prizeScore * 100)}% confidence). Legitimate organizations do not announce prizes via messaging apps.`,
        explanation_technical: `prize_lottery_fraud score=${prizeScore.toFixed(3)}.`,
        risk_weight: Math.round(prizeScore * 35),
        signal_type: "language",
      });
      riskScore += Math.round(prizeScore * 20);
    }

    // Credential theft
    if (credentialScore > 0.3) {
      const frag = extractFragment(rawInput, "password otp verify login") ?? rawInput.slice(0, 100);
      exhibits.push({
        id: String.fromCharCode(65 + exhibits.length),
        title: "Credential Harvesting",
        fragment: frag.slice(0, 200),
        context: frag.slice(0, 200),
        technique: "Zero-shot credential theft detection",
        explanation_simple: `Credential harvesting pattern detected (${Math.round(credentialScore * 100)}% confidence). Never share passwords or OTPs via messages.`,
        explanation_technical: `credential_theft score=${credentialScore.toFixed(3)}.`,
        risk_weight: Math.round(credentialScore * 30),
        signal_type: "language",
      });
      riskScore += Math.round(credentialScore * 20);
    }

    thinkingSteps.push(`Zero-shot top label: "${zeroShot.labels[0]}" (${Math.round((zeroShot.scores[0] ?? 0) * 100)}%)`);
  }

  // ── Signal 2: Spam detection ───────────────────────────────────────────────
  if (spamLabel === "SPAM") {
    thinkingSteps.push("Spam classifier flagged as SPAM");
    const frag = extractFragment(rawInput, "click link verify win") ?? rawInput.slice(0, 120);
    exhibits.push({
      id: String.fromCharCode(65 + exhibits.length),
      title: "Spam Message Pattern",
      fragment: frag.slice(0, 200),
      context: frag.slice(0, 200),
      technique: "BERT spam classifier (bert-tiny-finetuned-sms)",
      explanation_simple: "A spam detection model flagged this message. Spam and phishing often overlap.",
      explanation_technical: "Model: mrm8488/bert-tiny-finetuned-sms-spam-detection. Label: SPAM.",
      risk_weight: 20,
      signal_type: "language",
    });
    riskScore += 20;
  } else if (spamLabel) {
    thinkingSteps.push(`Spam classifier: ${spamLabel} (not spam)`);
  }

  // ── Signal 3: Negative/urgent sentiment ───────────────────────────────────
  if (sentimentLabel === "NEGATIVE") {
    thinkingSteps.push("Sentiment: NEGATIVE (urgency/threat proxy)");
    // Only add as exhibit if risk is already elevated
    if (riskScore > 20) {
      const frag = extractFragment(rawInput, "suspended blocked terminated warning") ?? rawInput.slice(0, 100);
      exhibits.push({
        id: String.fromCharCode(65 + exhibits.length),
        title: "Negative / Threatening Language",
        fragment: frag.slice(0, 200),
        context: frag.slice(0, 200),
        technique: "DistilBERT sentiment analysis",
        explanation_simple: "The message uses negative, threatening or fearful language, which is common in social engineering attacks.",
        explanation_technical: "Model: distilbert-base-uncased-finetuned-sst-2-english. Sentiment: NEGATIVE.",
        risk_weight: 8,
        signal_type: "language",
      });
      riskScore += 8;
    }
  }

  // ── Cap and build verdict ──────────────────────────────────────────────────
  riskScore = Math.min(100, riskScore);
  const verdict = toVerdict(riskScore);
  const confidence = calcConfidence(zeroShot, spamLabel, sentimentLabel, exhibits.length);

  // Re-index exhibit IDs
  exhibits.forEach((e, i) => { e.id = String.fromCharCode(65 + i); });

  thinkingSteps.push(`Combined risk: ${riskScore}/100, verdict: ${verdict}, confidence: ${confidence}%`);

  return {
    risk_score: riskScore,
    confidence,
    verdict,
    needs_human_review: confidence < 80 || (riskScore >= 26 && riskScore <= 74),
    human_review_reason: confidence < 80
      ? "HuggingFace models have moderate confidence on this input. Review evidence and verify through an official channel."
      : riskScore >= 26 && riskScore <= 74
      ? "Risk is in the uncertain zone (26–74). Human review recommended before taking action."
      : "",
    exhibits: exhibits.slice(0, 8),
    thinking_steps: thinkingSteps,
    simple_summary: buildSummary(verdict, riskScore, zeroShot),
    technical_summary: `HuggingFace multi-model pipeline. Risk=${riskScore}. Confidence=${confidence}%. Models: bart-large-mnli, bert-tiny-sms-spam, distilbert-sst2. Signals fired: ${exhibits.length}.`,
    what_to_do: buildWhatToDo(verdict, scanType),
    target_brand: "none",
    attack_type: zeroShot?.labels[0] ?? "none",
    engine_used: ["HuggingFace AI"],
    timestamp: new Date().toISOString(),
  };
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function toVerdict(score: number): AnalysisResult["verdict"] {
  if (score <= 25) return "safe";
  if (score <= 50) return "suspicious";
  if (score <= 75) return "dangerous";
  return "phishing";
}

function calcConfidence(
  zeroShot: HFZeroShotResult | null,
  spam: string | null,
  sentiment: string | null,
  exhibitCount: number
): number {
  let base = 50;
  if (zeroShot) base += 25;
  if (spam) base += 10;
  if (sentiment) base += 5;
  base += Math.min(10, exhibitCount * 2);
  return Math.min(88, base);
}

function buildSummary(verdict: string, score: number, zeroShot: HFZeroShotResult | null): string {
  if (verdict === "safe") return "HuggingFace AI found no strong phishing indicators. That does not guarantee safety — verify the sender independently.";
  if (verdict === "suspicious") return `HuggingFace AI flagged suspicious patterns (risk ${score}/100). Review the evidence before clicking any links.`;
  if (verdict === "dangerous") return `HuggingFace AI detected dangerous patterns (risk ${score}/100). Do not click links or share credentials.`;
  return `HuggingFace AI detected multiple phishing indicators (risk ${score}/100). ${zeroShot ? `Top signal: "${zeroShot.labels[0]}".` : ""} Do not proceed.`;
}

function buildWhatToDo(verdict: string, _type: ScanType): string[] {
  if (verdict === "safe") return [
    "Still verify: open the official website by typing its address manually, do not click this link.",
    "If it mentions any account action, log in to the official app independently to check.",
  ];
  return [
    "Do NOT click any links in this message.",
    "Do NOT enter passwords, OTPs, card numbers or personal details.",
    "Report to cybercrime.gov.in or call 1930 (India cybercrime helpline).",
    "Block the sender if on WhatsApp/SMS.",
    "Verify the claim through the official organization's known phone number or website.",
  ];
}

function getLabelExplanation(label: string): string {
  const map: Record<string, string> = {
    "phishing attempt": "This matches known phishing patterns where attackers impersonate trusted entities.",
    "financial scam": "Financial scams trick victims into sending money or revealing banking credentials.",
    "credential theft": "The message appears designed to steal passwords, OTPs, or login credentials.",
    "prize lottery fraud": "Unexpected prize claims are almost always scams. Legitimate lotteries do not contact random winners.",
    "investment fraud": "Guaranteed high-return investments are a classic fraud pattern. SEBI prohibits such promises.",
    "job scam": "Upfront fee job offers are fraudulent. Legitimate employers never ask candidates to pay first.",
    "urgent security alert": "Artificial urgency is a social engineering tactic to prevent rational thinking.",
    "legitimate message": "No strong phishing indicators detected by zero-shot model.",
  };
  return map[label] ?? "";
}

function extractFragment(text: string, keywords: string): string | null {
  const words = keywords.toLowerCase().split(/\s+/);
  const lower = text.toLowerCase();
  for (const word of words) {
    const idx = lower.indexOf(word);
    if (idx !== -1) {
      return text.slice(Math.max(0, idx - 40), Math.min(text.length, idx + word.length + 80)).trim();
    }
  }
  return null;
}

// ── Main export ───────────────────────────────────────────────────────────────
export interface HFAttempt {
  ok: boolean;
  data?: AnalysisResult;
  errorMessage?: string;
}

export async function analyzeWithHuggingFace(
  content: string,
  scanType: ScanType
): Promise<HFAttempt> {
  const apiKey = process.env.HUGGINGFACE_API_KEY ?? process.env.HF_TOKEN ?? "";

  if (!apiKey.trim()) {
    return { ok: false, errorMessage: "No HuggingFace API key configured (HUGGINGFACE_API_KEY)" };
  }

  // Truncate for API limits
  const text = content.slice(0, 1500);

  let zeroShot: HFZeroShotResult | null = null;
  let spamLabel: string | null = null;
  let sentimentLabel: string | null = null;

  // Run all three models in parallel for speed
  const [zsResult, spamResult, sentResult] = await Promise.allSettled([
    // 1. Zero-shot classification
    hfPost<HFZeroShotResult>(
      MODELS.zeroShot,
      {
        inputs: text,
        parameters: {
          candidate_labels: PHISHING_LABELS,
          multi_label: false,
        },
      },
      apiKey
    ),
    // 2. Spam detection
    hfPost<HFClassifyResult[]>(
      MODELS.spamDetect,
      { inputs: text },
      apiKey
    ),
    // 3. Sentiment (urgency proxy)
    hfPost<HFClassifyResult[][]>(
      MODELS.sentiment,
      { inputs: text },
      apiKey
    ),
  ]);

  if (zsResult.status === "fulfilled" && Array.isArray(zsResult.value?.labels)) {
    zeroShot = zsResult.value;
  }

  if (spamResult.status === "fulfilled") {
    const arr = spamResult.value;
    if (Array.isArray(arr) && arr.length > 0) {
      const top = arr.reduce((a, b) => (a.score > b.score ? a : b));
      spamLabel = top.label.toUpperCase();
    }
  }

  if (sentResult.status === "fulfilled") {
    const nested = sentResult.value;
    if (Array.isArray(nested) && nested.length > 0) {
      const arr = nested[0];
      if (Array.isArray(arr) && arr.length > 0) {
        const top = arr.reduce((a, b) => (a.score > b.score ? a : b));
        sentimentLabel = top.label.toUpperCase();
      }
    }
  }

  // If all three failed, return failure
  if (!zeroShot && !spamLabel && !sentimentLabel) {
    const errors = [zsResult, spamResult, sentResult]
      .filter((r): r is PromiseRejectedResult => r.status === "rejected")
      .map((r) => String((r.reason as Error)?.message ?? r.reason))
      .join("; ");
    return { ok: false, errorMessage: `All HuggingFace models failed: ${errors}` };
  }

  try {
    const data = buildResult(zeroShot, spamLabel, sentimentLabel, content, scanType);
    return { ok: true, data };
  } catch (e) {
    return { ok: false, errorMessage: `Result assembly failed: ${e instanceof Error ? e.message : String(e)}` };
  }
}
