export type ScanType = "email" | "whatsapp" | "image" | "qr" | "url";
export type Verdict = "safe" | "suspicious" | "dangerous" | "phishing";
export type SignalType = "url" | "sender" | "language" | "domain" | "reputation" | "structure";
export interface Exhibit {
 id:string; title:string; fragment:string; context:string; technique:string;
 explanation_simple:string; explanation_technical:string; risk_weight:number; signal_type:SignalType;
}
export interface AnalysisResult {
 risk_score:number; confidence:number; verdict:Verdict; needs_human_review:boolean; human_review_reason:string;
 exhibits:Exhibit[]; thinking_steps:string[]; simple_summary:string; technical_summary:string;
 what_to_do:string[]; target_brand:string; attack_type:string; engine_used:string[];
 reviewed_as?:"phishing"|"safe"; timestamp?:string;
}
