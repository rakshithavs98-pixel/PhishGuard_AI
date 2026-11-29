import {NextResponse} from "next/server";
import {ScanRequestSchema} from "@/lib/schema";
import {enforceRateLimit} from "@/lib/rate-limit";
import {executeScan} from "@/lib/scan";
export const runtime="nodejs";
export const maxDuration=30;
export const dynamic="force-dynamic";
const MAX_BODY_BYTES=4_500_000;
async function readJsonBounded(req:Request):Promise<{ok:true;value:unknown}|{ok:false;status:number;message:string}>{
 const reader=req.body?.getReader();
 if(!reader)return {ok:false,status:400,message:"Request body is empty."};
 const chunks:Uint8Array[]=[];let total=0;
 try{
  while(true){const {done,value}=await reader.read();if(done)break;if(value){total+=value.byteLength;if(total>MAX_BODY_BYTES){void reader.cancel().catch(()=>undefined);return {ok:false,status:413,message:"Request too large. Upload a smaller image or paste extracted text."};}chunks.push(value);}}
 }catch{return {ok:false,status:400,message:"Could not read the request body."};}
 const joined=new Uint8Array(total);let offset=0;for(const chunk of chunks){joined.set(chunk,offset);offset+=chunk.byteLength;}
 try{return {ok:true,value:JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(joined)) as unknown};}
 catch{return {ok:false,status:400,message:"Request body is not valid UTF-8 JSON."};}
}
export async function POST(req:Request){
 const ct=req.headers.get("content-type")||"";
 if(ct.toLowerCase().split(";")[0].trim()!=="application/json")return NextResponse.json({error:"Content-Type must be application/json."},{status:415,headers:{"Cache-Control":"no-store"}});
 const len=req.headers.get("content-length");if(len&&(!/^\d+$/.test(len)||Number(len)>MAX_BODY_BYTES))return NextResponse.json({error:"Request too large or invalid Content-Length."},{status:413,headers:{"Cache-Control":"no-store"}});
 const limit=await enforceRateLimit(req);if(!limit.allowed)return NextResponse.json({error:"Rate limit reached. Please wait before scanning again."},{status:429,headers:{"Retry-After":"3600","Cache-Control":"no-store"}});
 const body=await readJsonBounded(req);if(!body.ok)return NextResponse.json({error:body.message},{status:body.status,headers:{"Cache-Control":"no-store"}});
 const parsed=ScanRequestSchema.safeParse(body.value);if(!parsed.success)return NextResponse.json({error:parsed.error.issues[0]?.message||"Invalid scan request."},{status:400,headers:{"Cache-Control":"no-store"}});
 if(parsed.data.image){const {mimeType,data}=parsed.data.image;if(!/^[A-Za-z0-9+/]+={0,2}$/.test(data)||data.length%4!==0)return NextResponse.json({error:"Image encoding is invalid."},{status:400,headers:{"Cache-Control":"no-store"}});if(data.length>3_800_000)return NextResponse.json({error:"Image too large after encoding. Use a smaller image."},{status:413,headers:{"Cache-Control":"no-store"}});if(!new Set(["image/png","image/jpeg","image/webp","image/gif"]).has(mimeType))return NextResponse.json({error:"Image format is not supported."},{status:415,headers:{"Cache-Control":"no-store"}});const bytes=Buffer.from(data,"base64");const isPng=bytes.length>=8&&bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]));const isJpeg=bytes.length>=3&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255;const isWebp=bytes.length>=12&&bytes.toString("ascii",0,4)==="RIFF"&&bytes.toString("ascii",8,12)==="WEBP";const isGif=bytes.length>=6&&["GIF87a","GIF89a"].includes(bytes.toString("ascii",0,6));const mimeMatches=(mimeType==="image/png"&&isPng)||(mimeType==="image/jpeg"&&isJpeg)||(mimeType==="image/webp"&&isWebp)||(mimeType==="image/gif"&&isGif);if(!mimeMatches)return NextResponse.json({error:"Image file content does not match the declared image type."},{status:415,headers:{"Cache-Control":"no-store"}});}
 try{const result=await executeScan(parsed.data);return NextResponse.json({result,rateLimitMode:limit.source},{headers:{"Cache-Control":"no-store"}});}catch(e){console.error("PhishGuard scan failed",e instanceof Error?e.message:"unknown error");return NextResponse.json({error:"The scan could not be completed. Try again or use the built-in local scanner."},{status:500,headers:{"Cache-Control":"no-store"}});}
}
