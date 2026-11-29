import { z } from "zod";
export const scanTypes=["email","whatsapp","image","qr","url"] as const;
const mimes=["image/png","image/jpeg","image/webp","image/gif"] as const;
export const ScanRequestSchema=z.object({
 type:z.enum(scanTypes), content:z.string().max(50_000).optional().default(""),
 image:z.object({mimeType:z.enum(mimes),data:z.string().min(1).max(3_800_000)}).optional()
}).strict().superRefine((v,ctx)=>{if(!v.content.trim()&&!v.image)ctx.addIssue({code:z.ZodIssueCode.custom,message:"Enter content or upload an image before scanning."});});
export const GeminiResponseSchema=z.object({
 risk_score:z.number().int().min(0).max(100), confidence:z.number().int().min(0).max(100),
 verdict:z.enum(["safe","suspicious","dangerous","phishing"]),
 needs_human_review:z.boolean().optional().default(false),human_review_reason:z.string().max(1000).optional().default(""),
 exhibits:z.array(z.object({id:z.string().max(8).optional().default("A"),title:z.string().min(1).max(180),fragment:z.string().min(1).max(1000),context:z.string().max(1000).optional().default(""),technique:z.string().max(180).optional().default("Suspicious pattern"),explanation_simple:z.string().max(600).optional().default("Verify this through an official channel."),explanation_technical:z.string().max(1200).optional().default("AI assessment; independently verify claims."),risk_weight:z.number().int().min(0).max(40).optional().default(10),signal_type:z.enum(["url","sender","language","domain","reputation","structure"]).optional().default("language")})).max(12).optional().default([]),
 thinking_steps:z.array(z.string().max(160)).max(10).optional().default([]),simple_summary:z.string().min(1).max(800),technical_summary:z.string().max(2000).optional().default(""),what_to_do:z.array(z.string().max(300)).max(8).optional().default([]),target_brand:z.string().max(100).optional().default("none"),attack_type:z.string().max(100).optional().default("none")
});
export type GeminiResponse=z.infer<typeof GeminiResponseSchema>;
export type ScanRequest=z.infer<typeof ScanRequestSchema>;
