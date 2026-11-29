import {createHash} from "node:crypto";
import {getSupabase} from "./supabase";
const memory=new Map<string,{started:number;count:number}>(),WINDOW=3_600_000,LIMIT=12;
export async function enforceRateLimit(req:Request):Promise<{allowed:boolean;source:"supabase"|"memory"}>{
 const ip=req.headers.get("x-real-ip")||req.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim()||"unknown-client",salt=process.env.RATE_LIMIT_SALT||process.env.SUPABASE_URL||"local-rate-salt",hash=createHash("sha256").update(`${salt}:${ip}`).digest("hex"),db=getSupabase();
 if(db){try{const [h,d]=await Promise.all([db.rpc("consume_rate_limit",{p_key_hash:`${hash}:hour`,p_limit:20,p_window_seconds:3600}),db.rpc("consume_rate_limit",{p_key_hash:`${hash}:day`,p_limit:100,p_window_seconds:86400})]);if(!h.error&&!d.error)return{allowed:h.data===true&&d.data===true,source:"supabase"};}catch{/* best-effort memory fallback */}}
 const now=Date.now(),cur=memory.get(hash);if(!cur||now-cur.started>=WINDOW){memory.set(hash,{started:now,count:1});return{allowed:true,source:"memory"};}cur.count++;if(memory.size>3000)for(const[k,v]of memory)if(now-v.started>WINDOW)memory.delete(k);return{allowed:cur.count<=LIMIT,source:"memory"};
}
