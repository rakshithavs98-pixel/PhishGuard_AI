import {describe,it,expect} from "vitest";
import {runRuleEngine,validateEvidenceFragments,combineResults,__test} from "../src/lib/rules";

describe("PhishGuard deterministic rules",()=>{
 it("finds a known shortener without visiting it",()=>{
  const r=runRuleEngine("Please review https://bit.ly/fake-login", "email");
  expect(r.exhibits.some(e=>e.title.includes("Shortened"))).toBe(true);
  expect(r.technical_summary).toContain("URLs were not opened");
 });
 it("detects a credential urgency lure",()=>{
  const text="Your account will be suspended in 24 hours. Verify your account and enter your password now.";
  const r=runRuleEngine(text,"whatsapp");
  expect(r.risk_score).toBeGreaterThan(0);
  expect(r.exhibits.some(e=>e.title.includes("Urgency"))).toBe(true);
  expect(r.needs_human_review).toBe(true);
 });
 it("handles empty and null-byte input robustly",()=>{
  expect(runRuleEngine("\0", "email").risk_score).toBe(0);
  expect(runRuleEngine("", "url").exhibits).toHaveLength(0);
 });
 it("does not accept fabricated evidence fragments",()=>{
  expect(validateEvidenceFragments([{fragment:"paypa1.com"},{fragment:"not in source"}],"visit paypa1.com")).toEqual([{fragment:"paypa1.com"}]);
 });
 it("parses defanged URL forms",()=>{
  expect(__test.hostOf("hxxps://paypa1.com/login")).toBe("paypa1.com");
  expect(__test.hostOf("hxxps://paypal[.]com" )).toBe("paypal.com");
 });
 it("extracts bracket-defanged URLs for lookalike analysis",()=>{
  const r=runRuleEngine("Verify now at hxxps://paypa1[.]com/login","email");
  expect(r.exhibits.some(e=>e.title.includes("typosquatting"))).toBe(true);
 });
 it("raises the risk score when a job lure explicitly requests an upfront fee",()=>{
  const r=runRuleEngine("Work from home earn ₹5000 per day. Pay registration fee.","whatsapp");
  expect(r.risk_score).toBeGreaterThan(25);
  expect(r.exhibits.some(e=>e.title.includes("Upfront fee"))).toBe(true);
 });
 it("combines AI with deterministic findings and requires review in gray zone",()=>{
  const source="Please verify your account immediately at https://example.xyz/login";
  const rule=runRuleEngine(source,"email");
  const combined=combineResults(rule,{risk_score:48,confidence:70,verdict:"suspicious",needs_human_review:false,simple_summary:"Review the link.",exhibits:[{id:"A",title:"Signal",fragment:"https://example.xyz/login",context:"",technique:"url",explanation_simple:"Check the URL.",explanation_technical:"",risk_weight:15,signal_type:"url"},{id:"B",title:"Invented",fragment:"invented-claim",context:"",technique:"x",explanation_simple:"x",explanation_technical:"x",risk_weight:15,signal_type:"url"}]},"Gemini","please verify your account immediately at https://example.xyz/login");
  expect(combined.exhibits.some(e=>e.title==="Invented")).toBe(false);
  expect(combined.needs_human_review).toBe(true);
  expect(combined.engine_used).toContain("Rules");
 });
});
