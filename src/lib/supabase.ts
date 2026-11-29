import {createClient,type SupabaseClient} from "@supabase/supabase-js";
let cached:SupabaseClient|null|undefined;
export function getSupabase():SupabaseClient|null{
 if(cached!==undefined)return cached;const url=process.env.SUPABASE_URL,secret=process.env.SUPABASE_SECRET_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY;
 if(!url||!secret){cached=null;return null;}
 try{cached=createClient(url,secret,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false},global:{headers:{"X-Client-Info":"phishguard-ai-server"}}});}catch{cached=null;}return cached;
}
