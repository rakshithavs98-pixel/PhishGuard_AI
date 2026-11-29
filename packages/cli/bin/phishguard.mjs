#!/usr/bin/env node
import { runRuleEngine } from "../lib/rules.mjs";
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';

const args = process.argv.slice(2);
const flag = (name, fallback = null) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] || fallback : fallback; };
const has = (name) => args.includes(name);
const help = `PhishGuard AI CLI — defensive message/link triage

Usage:
  phishguard --text "suspicious message" [--type email|whatsapp|url|qr|image]
  phishguard --file message.eml [--type email]
  cat message.txt | phishguard [--type email]

Options:
  --server <url>   PhishGuard web origin (or PHISHGUARD_SERVER env var)
  --type <type>    email, whatsapp, url, qr, image (default: email)
  --file <path>    Read text content from a file (e.g. .eml)
  --image <path>   Analyze an image/QR screenshot via your server
  --text <text>    Scan provided text
  --json           Print complete JSON report
  --offline        Force local rule-only detection
  --help           Show this help

This tool never opens extracted URLs. For Gemini-based analysis, configure Gemini keys only on your server.
`;
if (has('--help') || has('-h')) { console.log(help); process.exit(0); }
const supported = new Set(['email', 'whatsapp', 'url', 'qr', 'image']);
const imagePath = flag('--image');
const type = flag('--type', imagePath ? 'image' : 'email');
if (!supported.has(type)) { console.error(`Unsupported scan type: ${type}`); process.exit(2); }
let content = flag('--text');
if (imagePath && flag('--file')) { console.error('Use either --file for text or --image for an image, not both.'); process.exit(2); }
if (imagePath && !['image','qr'].includes(type)) { console.error('--image requires --type image or --type qr.'); process.exit(2); }
let imagePayload = null;
if (imagePath) {
  try {
    const bytes = await readFile(imagePath);
    if (bytes.length > 2_800_000) { console.error('Image exceeds 2.8 MB. Crop or compress it before scanning.'); process.exit(2); }
    const png = bytes.length >= 8 && bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
    const jpeg = bytes.length >= 3 && bytes[0]===255 && bytes[1]===216 && bytes[2]===255;
    const webp = bytes.length >= 12 && bytes.toString('ascii',0,4)==='RIFF' && bytes.toString('ascii',8,12)==='WEBP';
    const gif = bytes.length >= 6 && ['GIF87a','GIF89a'].includes(bytes.toString('ascii',0,6));
    const mimeType = png?'image/png':jpeg?'image/jpeg':webp?'image/webp':gif?'image/gif':null;
    if (!mimeType) { console.error('Image magic bytes are not a supported PNG/JPEG/WEBP/GIF.'); process.exit(2); }
    imagePayload = { mimeType, data: bytes.toString('base64') };
  } catch (e) { console.error(`Unable to read image: ${e instanceof Error ? e.message : 'file error'}`); process.exit(2); }
}
if (flag('--file')) {
  try { content = await readFile(flag('--file'), 'utf8'); }
  catch (e) { console.error(`Unable to read input file: ${e instanceof Error ? e.message : 'file error'}`); process.exit(2); }
}
if (!content && !process.stdin.isTTY) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity }); const lines = [];
  for await (const line of rl) { lines.push(line); if (lines.join('\n').length > 50000) break; }
  content = lines.join('\n');
}
if (!content?.trim() && !imagePayload) { console.error(help); process.exit(2); }
content = (content || '').slice(0, 50000).replace(/\0/g, '');
if (flag('--file') && /\.(png|jpe?g|webp|gif)$/i.test(flag('--file'))) { console.error('For an image, use --image <path> rather than --file.'); process.exit(2); }

const localResult = runRuleEngine(content, type);
const serverInput = flag('--server', process.env.PHISHGUARD_SERVER || '').trim();
let server = '';
if (serverInput) {
  try {
    const parsed = new URL(serverInput);
    const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
    if (!['https:', 'http:'].includes(parsed.protocol) || (parsed.protocol !== 'https:' && !localHost) || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== '/') {
      throw new Error('Use an HTTPS origin only (HTTP is allowed for localhost), with no path/query/credentials.');
    }
    server = parsed.origin;
  } catch (e) {
    console.error(`Invalid --server URL: ${e instanceof Error ? e.message : 'invalid URL'}`);
    process.exit(2);
  }
}
let result = localResult; let remoteError = null;
if (server && !has('--offline')) {
  try {
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 25000);
    try {
      const response = await fetch(`${server}/api/scan`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type, content, ...(imagePayload ? { image: imagePayload } : {}) }), signal: controller.signal });
      const json = await response.json(); if (!response.ok || !json.result) throw new Error(json.error || `HTTP ${response.status}`); result = json.result;
    } finally { clearTimeout(timer); }
  } catch (e) { remoteError = e instanceof Error ? e.message : 'remote scan failed'; }
}
if (imagePayload && (!server || has('--offline') || remoteError)) { console.error(`Image analysis needs the remote Gemini server; this CLI has no local OCR/QR decoder.${remoteError ? ` Server error: ${remoteError}` : ''}`); process.exit(3); }
if (remoteError) result = { ...localResult, technical_summary: `${localResult.technical_summary}\nRemote scan unavailable: ${remoteError}`, engine_used: ['CLI local rules', 'Remote unavailable'] };
if (has('--json')) console.log(JSON.stringify(result, null, 2));
else {
  console.log(`\nPhishGuard AI · ${result.verdict.toUpperCase()} · Risk ${result.risk_score}/100 · Confidence ${result.confidence ?? localResult.confidence}%`);
  console.log(`Review required: ${result.needs_human_review ? 'YES' : 'NO'}`);
  console.log(`Engine: ${(result.engine_used || []).join(' + ')}`);
  console.log(`\n${result.simple_summary}`);
  for (const [i, e] of (result.exhibits || []).entries()) console.log(`\n[${String.fromCharCode(65 + i)}] ${e.title} (+${e.risk_weight})\n  ${e.fragment}`);
  if (remoteError) console.log(`\nNote: Using local fallback. ${remoteError}`);
}
