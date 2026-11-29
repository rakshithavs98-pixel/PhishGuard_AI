/* Generated from src/lib/rules.ts by npm run sync:cli-rules. Do not edit manually. */
const BRANDS = { paypal: ["paypal.com"], amazon: ["amazon.com", "amazon.in"], google: ["google.com"], microsoft: ["microsoft.com", "live.com", "outlook.com"], apple: ["apple.com"], facebook: ["facebook.com", "meta.com"], instagram: ["instagram.com"], netflix: ["netflix.com"], sbi: ["sbi.co.in"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"], axis: ["axisbank.com"], phonepe: ["phonepe.com"], paytm: ["paytm.com"], irctc: ["irctc.co.in"], aadhaar: ["uidai.gov.in"], flipkart: ["flipkart.com"], whatsapp: ["whatsapp.com"], linkedin: ["linkedin.com"] };
const SHORT = new Set(["bit.ly", "tinyurl.com", "t.ly", "rb.gy", "cutt.ly", "is.gd", "ow.ly", "buff.ly", "short.io", "t.co", "rebrand.ly", "lnkd.in", "tiny.cc"]);
const RISKY_TLD = new Set(["xyz", "tk", "ml", "ga", "cf", "gq", "top", "click", "link", "loan", "online", "site", "icu", "buzz", "work", "rest", "country"]);
const PHRASES = [
    ["urgency", ["immediately", "within 24 hours", "in 24 hours", "urgent", "act now", "account will be suspended", "will be blocked", "final warning", "verify now", "expires today", "limited time", "last chance", "legal action"], 16, "Urgency or time pressure", "Social engineering urgency", "The message pressures you to act quickly instead of verifying the request.", "language"],
    ["credential", ["verify your account", "confirm your password", "enter your password", "share otp", "send otp", "update kyc", "kyc expired", "login to avoid", "unlock your account", "card details", "bank details"], 24, "Credential or OTP request", "Credential harvesting", "Never share OTPs or passwords through a message link. Use the official app or website you type yourself.", "language"],
    ["prize", ["you have won", "won a prize", "lucky draw", "congratulations winner", "claim your prize", "kbc", "lottery winner", "free gift"], 35, "Prize or lottery claim", "Prize / lottery lure", "Unexpected prize messages that ask you to claim something are a common scam pattern.", "language"],
    ["job", ["work from home", "registration fee", "earn ₹", "earn rs", "per day", "no experience needed", "task completed", "telegram job"], 23, "Potential task/job scam", "Upfront-fee job lure", "Be suspicious of easy-income offers requiring a registration fee before work.", "language"],
    ["investment", ["guaranteed returns", "daily profit", "double your money", "risk free investment", "multiply your money", "crypto trading group"], 25, "Guaranteed investment return", "Investment fraud pattern", "Promises of guaranteed or unusually high returns are a major warning sign.", "language"],
    ["fear", ["police case", "arrest warrant", "account terminated", "electricity disconnected", "sim will be blocked", "your number will be blocked", "cybercrime case"], 18, "Threat or fear language", "Threat-based social engineering", "Threatening legal, telecom or account action can be used to make you panic.", "language"],
    ["forwarding", ["forward to 10 people", "forward to friends", "share with all", "send to 5 groups", "forward this message", "to activate share"], 25, "Forced forwarding", "Viral sharing manipulation", "Legitimate services should not require forwarding a message to unlock an offer.", "language"]
];
function lev(a, b) { const prev = Array.from({ length: b.length + 1 }, (_, i) => i); let p = prev; for (let i = 1; i <= a.length; i++) {
    const c = [i];
    for (let j = 1; j <= b.length; j++)
        c[j] = Math.min(c[j - 1] + 1, p[j] + 1, p[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    p = c;
} return p[b.length]; }
function urlsIn(text) { const m = text.match(/(?:https?:\/\/|hxxps?:\/\/|h\[tt\]ps?:\/\/)[^\s<>"'{}|\\^`]+/gi) || []; return [...new Set(m.map(x => x.replace(/[),.;!?]+$/g, "")))].slice(0, 40); }
function normalize(raw) { return raw.trim().replace(/^hxxps:/i, "https:").replace(/^hxxp:/i, "http:").replace(/^h\[tt\]ps:/i, "https:").replace(/\[\.\]/g, ".").replace(/\(dot\)/gi, "."); }
function hostOf(raw) { try {
    let u = normalize(raw);
    if (!/^https?:\/\//i.test(u))
        u = `https://${u}`;
    return new URL(u).hostname.toLowerCase().replace(/\.$/, "");
}
catch {
    return null;
} }
function toVerdict(s) { return s <= 25 ? "safe" : s <= 50 ? "suspicious" : s <= 75 ? "dangerous" : "phishing"; }
export function validateEvidenceFragments(items, source) { return items.filter(x => x.fragment.trim().length > 0 && source.includes(x.fragment.trim())); }
export function runRuleEngine(raw, type) {
    const input = raw.replace(/\u0000/g, "").slice(0, 50_000), lower = input.toLowerCase(), signals = new Map();
    let next = 0;
    const add = (key, title, fragment, technique, simple, technical, weight, signal) => { if (!fragment || signals.has(key))
        return; signals.set(key, { id: String.fromCharCode(65 + Math.min(next++, 25)), title, fragment: fragment.slice(0, 700), context: fragment.slice(0, 700), technique, explanation_simple: simple, explanation_technical: technical, risk_weight: weight, signal_type: signal }); };
    const urls = urlsIn(input);
    for (const url of urls) {
        const host = hostOf(url);
        if (!host)
            continue;
        if (host.includes("xn--") || /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u0370-\u03FF\u0400-\u04FF]/u.test(host))
            add(`unicode:${host}`, "Lookalike / encoded domain", url, "Homoglyph or IDN obfuscation", "The domain may use characters that resemble familiar letters. Check it carefully.", `Hostname ${host} contains punycode, invisible or non-Latin characters.`, 35, "domain");
        if (SHORT.has(host))
            add(`short:${host}`, "Shortened destination", url, "URL shortener", "The final destination is hidden behind a short link. Verify it before visiting.", `Recognized shortener ${host}; destination was not fetched.`, 15, "url");
        const seg = host.split("."), tld = seg.at(-1) || "";
        if (RISKY_TLD.has(tld))
            add(`tld:${host}`, "Higher-risk top-level domain", url, "TLD heuristic", `The link uses a .${tld} ending, which deserves scrutiny with other signals.`, `.${tld} heuristic only; TLD alone does not prove maliciousness.`, 10, "domain");
        if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host))
            add(`ip:${host}`, "IP address used as host", url, "Direct-IP URL", "This uses a numeric IP rather than a recognizable website name.", `URL hostname is ${host}; destination was not fetched.`, 25, "url");
        if (url.toLowerCase().startsWith("http://") && /login|signin|verify|account|payment|pay|kyc|password/i.test(url))
            add(`http:${host}`, "Unencrypted sensitive URL", url, "HTTP on sensitive path", "This link uses unencrypted HTTP while suggesting a sensitive action.", "HTTP URL contains a login/payment/credential-related path or query.", 10, "url");
        if (/login|signin|verify|secure|account|password|kyc|update/i.test(url))
            add(`path:${host}`, "Sensitive-action wording in URL", url, "Credential lure URL", "This address uses words often seen in login or verification lures.", "URL string matches sensitive-action keyword heuristic.", 10, "url");
        for (const [brand, domains] of Object.entries(BRANDS)) {
            if (domains.some(d => host === d || host.endsWith(`.${d}`)))
                continue;
            const base = seg.length >= 2 ? seg.slice(-2).join(".") : host;
            for (const official of domains) {
                const known = official.split(".")[0], candidate = base.split(".")[0], dist = lev(candidate, known);
                if (candidate.length >= 4 && known.length >= 4 && dist > 0 && dist <= 2) {
                    add(`typo:${brand}:${host}`, "Possible brand typosquatting", url, "Lookalike domain", `The domain resembles ${brand}, but is not the official domain in our reference list.`, `Candidate ${host}; reference ${official}; label edit distance ${dist}. False positives are possible.`, 30, "domain");
                    break;
                }
                if ((host.includes(brand) || host.includes(known)) && host !== official && !host.endsWith(`.${official}`)) {
                    add(`brand:${brand}:${host}`, "Brand name in non-official domain", url, "Brand/domain mismatch", `The address mentions ${brand} but does not match its listed official domain.`, `Host ${host}; reference ${official}; verify exact domain.`, 20, "domain");
                    break;
                }
            }
        }
    }
    const from = input.match(/^From:.*?([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/im)?.[1]?.toLowerCase();
    const reply = input.match(/^Reply-To:.*?([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/im)?.[1]?.toLowerCase();
    const sender = input.match(/^From:\s*(.+)$/im)?.[1]?.trim();
    if (sender && from && /paypal|amazon|sbi|hdfc|icici|microsoft|google|apple/i.test(sender)) {
        const d = from.split("@")[1];
        const brand = Object.entries(BRANDS).find(([b, ds]) => sender.toLowerCase().includes(b) || ds.some(x => sender.toLowerCase().includes(x)));
        if (brand && !brand[1].some(x => d === x || d.endsWith(`.${x}`)))
            add("sender-mismatch", "Sender display/domain mismatch", sender, "Brand impersonation", "The sender name claims a known brand, but the email address uses another domain.", `Display: ${sender}; address domain: ${d}; expected: ${brand[1].join(", ")}.`, 28, "sender");
    }
    if (from && reply && from.split("@")[1] !== reply.split("@")[1])
        add("reply-mismatch", "Reply-To differs from sender", `From: ${from} · Reply-To: ${reply}`, "Reply-To mismatch", "Replies may go to a different domain than the sender. Verify independently.", `From domain ${from.split("@")[1]} differs from Reply-To domain ${reply.split("@")[1]}.`, 20, "sender");
    const auth = input.match(/^Authentication-Results:\s*(.+)$/im)?.[1] || input;
    for (const [key, pattern, title, weight] of [["spf", /\bspf=fail\b/i, "SPF authentication failed", 20], ["dkim", /\bdkim=none\b/i, "DKIM signature absent", 10], ["dmarc", /\bdmarc=fail\b/i, "DMARC authentication failed", 20]]) {
        const hit = auth.match(pattern);
        if (hit)
            add(`auth:${key}`, title, hit[0], "Email authentication signal", "An email authentication check did not pass; interpret with other evidence.", `Authentication pattern matched: ${key}.`, weight, "sender");
    }
    const bulk = input.match(/^X-Mailer:.*(?:bulk|mass|mailer|campaign).*$/im);
    if (bulk)
        add("bulk-mailer", "Bulk-mailer header", bulk[0], "Bulk mail header", "Legitimate newsletters may use bulk mailers; check the other evidence too.", "X-Mailer contains a bulk/campaign keyword.", 8, "structure");
    for (const [key, phrases, weight, title, tech, simple, signal] of PHRASES) {
        const phrase = phrases.find(p => lower.includes(p.toLowerCase()));
        if (phrase) {
            const pos = lower.indexOf(phrase.toLowerCase());
            const frag = input.slice(Math.max(0, pos - 35), Math.min(input.length, pos + phrase.length + 35)).trim() || phrase;
            add(key, title, frag, tech, simple, `Matched phrase: ${phrase}`, weight, signal);
        }
    }
    const jobContext = /(?:work from home|earn\s*(?:₹|rs\.?|inr)|per day|no experience needed|data entry|part[- ]time|task[- ]based)/i.test(input);
    const feeHit = input.match(/(?:registration|joining|advance|security) fee|upfront (?:payment|fee|deposit)|pay (?:a )?(?:registration )?fee|deposit (?:to )?(?:start|join|get) (?:the )?job/i);
    if (jobContext && feeHit)
        add("job-upfront-fee", "Upfront fee requested for a job offer", feeHit[0], "Task/job scam with advance-fee request", "A job offer that asks for a fee before work begins is a strong warning sign. Verify the employer through an independently found official channel.", "Job/income language co-occurs with an explicit fee/deposit request; heuristic only.", 20, "language");
    if (type === "whatsapp" && /(?:\+?91[-\s]?)?[6-9]\d{9}/.test(input) && /bank|kyc|blocked|prize|payment|otp/i.test(input))
        add("wa-number", "Mobile number in suspicious request", input.match(/(?:\+?91[-\s]?)?[6-9]\d{9}/)[0], "Unverified sender contact", "A message combines a mobile number with a high-risk request. Verify through an official number.", "Indian mobile pattern occurs alongside banking, KYC, prize, OTP or payment terms.", 8, "sender");
    if (type === "qr" && /upi:\/\/pay\?/i.test(input)) {
        const p = input.match(/[?&]pa=([^&]+)/i)?.[1], a = input.match(/[?&]am=([^&]+)/i)?.[1];
        add("upi", "UPI payment QR", input.slice(0, 500), "Payment intent encoded in QR", `This QR contains a payment instruction${a ? ` for the preset amount ${a}` : ""}. Verify the payee before confirming in your UPI app.`, `UPI pay intent; payee ${p || "not parsed"}; amount ${a || "not preset"}. No payment initiated.`, 10, "structure");
    }
    const exhibits = [...signals.values()].slice(0, 12), risk_score = Math.min(100, exhibits.reduce((n, e) => n + e.risk_weight, 0)), verdict = toVerdict(risk_score), confidence = Math.min(65, Math.max(35, 35 + exhibits.length * 6));
    return { risk_score, confidence, verdict, needs_human_review: true, human_review_reason: "Local-rule-only result has limited confidence. Review evidence and verify through an official channel.", exhibits, thinking_steps: ["Input normalized and size-checked", "URLs and email observables extracted", "Local pattern rules evaluated", "Evidence fragments assembled"], simple_summary: exhibits.length ? `Local checks found ${exhibits.length} signal(s). This is a screening result, not proof; review exact evidence before acting.` : "Local checks found no strong known pattern. That does not prove the message or link is safe; verify the sender independently.", technical_summary: `Rule engine only · ${exhibits.length} signals · extracted URLs ${urls.length} · URLs were not opened.`, what_to_do: ["Do not enter passwords or OTPs from this message.", "Open the official app or type the official website address yourself.", "Verify payment, KYC, job or prize claims with a known official contact."], target_brand: "none", attack_type: "none", engine_used: ["Rules"] };
}
export function combineResults(rule, ai, engine, source) {
    const validAi = validateEvidenceFragments(ai.exhibits || [], source), score = Math.min(100, Math.max(rule.risk_score >= 70 ? rule.risk_score : 0, Math.round(rule.risk_score * .58 + ai.risk_score * .42))), verdict = toVerdict(score), seen = new Set();
    const exhibits = [...rule.exhibits, ...validAi].filter(e => { const k = `${e.title.toLowerCase()}|${e.fragment.toLowerCase()}`; if (seen.has(k))
        return false; seen.add(k); return true; }).slice(0, 12).map((e, i) => ({ ...e, id: String.fromCharCode(65 + i) }));
    const confidence = Math.min(95, Math.max(45, Math.round(ai.confidence * .58 + Math.min(95, 45 + rule.exhibits.length * 7) * .42))), disagreement = Math.abs(rule.risk_score - ai.risk_score) >= 35, needs_human_review = Boolean(ai.needs_human_review) || confidence < 85 || disagreement || (score >= 26 && score <= 74);
    return { risk_score: score, confidence, verdict, needs_human_review, human_review_reason: needs_human_review ? (disagreement ? "Gemini and deterministic indicators differ materially." : ai.human_review_reason || "Confidence or risk is in the review range; confirm before acting.") : "Signals agree with high confidence.", exhibits, thinking_steps: ["Input validated", "Deterministic indicators evaluated", `${engine} analysis completed`, `Evidence fragments checked against the input`, `Risk and review state assembled`], simple_summary: `${ai.simple_summary} ${rule.exhibits.length ? `Local checks also found ${rule.exhibits.length} indicator(s).` : "No strong known local rule fired."}`, technical_summary: [ai.technical_summary, rule.technical_summary, `AI score ${ai.risk_score}; rule score ${rule.risk_score}; combined ${score}.`].filter(Boolean).join("\n"), what_to_do: ai.what_to_do?.length ? ai.what_to_do : rule.what_to_do, target_brand: ai.target_brand || "none", attack_type: ai.attack_type || "none", engine_used: [engine, "Rules"] };
}
export const __test = { lev, normalize, hostOf, toVerdict, urlsIn };
