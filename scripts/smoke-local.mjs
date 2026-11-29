import assert from "node:assert/strict";
import { runRuleEngine, validateEvidenceFragments, __test } from "../src/lib/rules.ts";

const phishing = 'From: "PayPal Support" <billing@fake-mail.xyz>\nSubject: Your account will be suspended in 24 hours\n\nVerify your account immediately at http://paypa1.com/login and enter your password.';
const phish = runRuleEngine(phishing, "email");
assert.ok(phish.risk_score >= 25, "phishing fixture should score as elevated risk");
assert.ok(phish.exhibits.length > 0, "phishing fixture should have exhibits");
assert.equal(phish.needs_human_review, true, "rule-only decisions remain reviewable");
assert.ok(phish.exhibits.every(e => phishing.includes(e.fragment)), "local exhibits must be grounded in source text");

const prize = runRuleEngine("Congratulations, you have won a KBC lucky draw. Pay registration fee now and forward to friends.", "whatsapp");
assert.ok(prize.risk_score > 0 && prize.exhibits.length > 0);
assert.equal(runRuleEngine("Let's meet at the library tomorrow.", "whatsapp").risk_score, 0);
assert.equal(runRuleEngine("\0", "email").risk_score, 0);
assert.equal(__test.hostOf("hxxps://paypal[.]com"), "paypal.com");
const defanged = runRuleEngine("Verify now at hxxps://paypa1[.]com/login", "email");
assert.ok(defanged.exhibits.some(e => e.title.includes("typosquatting")), "bracket-defanged lookalike URLs should be analyzed");
const jobFee = runRuleEngine("Work from home earn ₹5000 per day. Pay registration fee.", "whatsapp");
assert.ok(jobFee.risk_score > 25 && jobFee.exhibits.some(e => e.title.includes("Upfront fee")), "job offer plus upfront fee should not appear low-risk");
assert.deepEqual(validateEvidenceFragments([{fragment:"verified"},{fragment:"fabricated"}], "verified only"), [{fragment:"verified"}]);
console.log("PASS: local phishing rules, evidence grounding, defanged URL normalization, false-alarm baseline, and human-review defaults.");
