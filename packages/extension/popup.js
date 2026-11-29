const $ = (id) => document.getElementById(id);
let activeTabUrl = "";
let selectedImage = null;
async function init() {
  const { endpoint } = await chrome.storage.sync.get({ endpoint: "" });
  $("endpointStatus").textContent = endpoint ? `Server: ${endpoint}` : "Server not configured";
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTabUrl = tab?.url || "";
    if (tab?.id && !$("content").value) {
      const injected = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(window.getSelection?.() || "").trim() });
      const selected = injected?.[0]?.result;
      if (selected) { $("content").value = selected; $("channel").value = "whatsapp"; }
    }
  } catch { /* Browser internal pages disallow scripting; user can paste content. */ }
}
$("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("configure").addEventListener("click", (event) => { event.preventDefault(); chrome.runtime.openOptionsPage(); });
$("page").addEventListener("click", () => { if (activeTabUrl) { $("content").value = activeTabUrl; $("channel").value = "url"; } });
$("attach").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async () => {
  const file = $("file").files?.[0]; if (!file) return;
  if (!['image/png','image/jpeg','image/webp','image/gif'].includes(file.type)) { $("status").textContent = "Choose a PNG, JPG, WEBP or GIF image."; $("status").className = "error"; return; }
  if (file.size > 20 * 1024 * 1024) { $("status").textContent = "Image must be smaller than 20 MB before compression."; $("status").className = "error"; return; }
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement('canvas'); canvas.width = Math.max(1, Math.round(bitmap.width * scale)); canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = canvas.getContext('2d'); if (!context) throw new Error('Image processing is unavailable.');
    context.drawImage(bitmap, 0, 0, canvas.width, canvas.height); bitmap.close();
    let blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.72));
    if (!blob) throw new Error('Could not process this image.');
    if (blob.size > 2_700_000) blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.52));
    if (!blob || blob.size > 2_800_000) throw new Error('Image is too large after compression. Crop it before upload.');
    const data = await new Promise((resolve, reject) => { const reader = new FileReader(); reader.onerror = () => reject(new Error('Could not read compressed image.')); reader.onload = () => resolve(String(reader.result).split(',')[1] || ''); reader.readAsDataURL(blob); });
    selectedImage = { mimeType: 'image/jpeg', data }; $("fileName").textContent = `Attached: ${file.name} · ${(file.size / 1024).toFixed(0)} KB original`;
    if (!["image", "qr"].includes($("channel").value)) $("channel").value = "image";
    $("status").textContent = "Image compressed locally. It will only be submitted when you click Scan."; $("status").className = "";
  } catch (e) { selectedImage = null; $("fileName").textContent = ""; $("status").textContent = e instanceof Error ? e.message : "Image could not be processed."; $("status").className = "error"; }
});
$("channel").addEventListener("change", () => { $("status").textContent = ""; });
async function decodeQr(file) {
  if (!('BarcodeDetector' in window)) return null;
  let bitmap;
  try {
    const detector = new BarcodeDetector({ formats: ['qr_code'] }); bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement('canvas'); canvas.width = Math.max(1, Math.round(bitmap.width * scale)); canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = canvas.getContext('2d'); if (!context) return null; context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const hits = await detector.detect(canvas); return hits[0]?.rawValue || null;
  } catch { return null; } finally { bitmap?.close(); }
}
$("scan").addEventListener("click", async () => {
  let content = $("content").value.trim(); const type = $("channel").value;
  if (type === "qr" && selectedImage) {
    const file = $("file").files?.[0]; const decoded = file ? await decodeQr(file) : null;
    if (decoded) { content = decoded; $("content").value = decoded; selectedImage = null; $("fileName").textContent = "QR decoded locally; image not sent."; }
    else if (!content) { $("status").textContent = "Could not decode this QR locally. Paste its decoded payload or URL into the input field."; $("status").className = "error"; return; }
  }
  if (!content && !(type === "image" && selectedImage)) { $("status").textContent = "Enter content or attach an image first."; $("status").className = "error"; return; }
  const { endpoint } = await chrome.storage.sync.get({ endpoint: "" });
  if (!endpoint) { $("status").textContent = "Configure your PhishGuard server URL first."; $("status").className = "error"; return; }
  const button = $("scan"); button.disabled = true; button.textContent = "Analyzing…"; $("status").textContent = "Submitting scan to your server…"; $("status").className = ""; $("result").classList.add("hidden");
  const payload = { type, content: content.slice(0, 50000) };
  if (type === 'image' && selectedImage) { payload.content = ''; payload.image = selectedImage; }
  try {
    const response = await fetch(`${endpoint.replace(/\/$/, "")}/api/scan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const json = await response.json(); if (!response.ok || !json.result) throw new Error(json.error || `Server error ${response.status}`);
    const r = json.result; $("result").classList.remove("hidden"); $("verdict").textContent = r.verdict; $("verdict").className = `badge ${r.verdict}`; $("score").textContent = `${r.risk_score}/100`;
    $("meterfill").style.width = `${r.risk_score}%`; $("meterfill").style.background = r.risk_score > 75 ? "#ff5968" : r.risk_score > 50 ? "#f48454" : r.risk_score > 25 ? "#f5ad35" : "#00c896"; $("summary").textContent = r.simple_summary;
    $("evidence").replaceChildren(); for (const exhibit of (r.exhibits || []).slice(0, 4)) { const card = document.createElement("div"); card.className = "exhibit"; const title = document.createElement("b"); title.textContent = `${exhibit.title} (+${exhibit.risk_weight})`; const fragment = document.createElement("code"); fragment.textContent = exhibit.fragment; card.append(title, fragment); $("evidence").append(card); }
    $("review").classList.toggle("hidden", !r.needs_human_review); $("status").textContent = `Analysis complete · ${r.engine_used.join(" + ")}`;
  } catch (e) { $("status").textContent = e instanceof Error ? e.message : "Unable to scan."; $("status").className = "error"; }
  finally { button.disabled = false; button.textContent = "Scan now →"; }
});
init();
