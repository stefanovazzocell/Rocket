import {
  CHUNK_SIZE,
  FLAG_COMPRESSED,
  GCM_TAG_SIZE,
  HEADER_SIZE,
  MAX_ROCKET_PAYLOAD_BYTES,
  RocketApiError,
  RocketClient,
  blindOprfInput,
  buildStoreZipBlob,
  calculatePowBits,
  checkAttachmentMimeMismatch,
  compressImageViaCanvas,
  createRocketShare,
  decryptObjectStream,
  deriveMasterAndSubkeys,
  derivePreKey,
  detectCanvasFingerprintProtection,
  generateShareId,
  getImageDimensions,
  getKdfEngineStatus,
  hashToOprfGroup,
  isSafeImageDimensions,
  isUriUnreserved,
  normalizeShareId,
  parseShareId,
  sanitizeFilename,
  sha256,
  solvePowAsync,
  stripImageMetadata,
  unblindOprfOutput,
  unpackEnvelopeStream,
  utf8Encode
} from "./rocket-client.js";
const NAMESPACE = "rocket";
const PINNED_INSTANCE_ID = document.querySelector('meta[name="rocket-instance-id"]')?.content.trim() || globalThis.__ROCKET_INSTANCE_ID__?.trim() || "";
const BYPASS_STORAGE_KEY = "rocket_bypass_token";
const RASTER_EXTS = /* @__PURE__ */ new Set(["png", "jpg", "jpeg", "gif", "webp"]);
const PROCESSABLE_IMG_EXTS = /* @__PURE__ */ new Set(["png", "jpg", "jpeg", "webp"]);
const TEXT_EXTS = /* @__PURE__ */ new Set(["txt", "md", "json", "csv", "log"]);
const MAX_TEXT_PREVIEW_BYTES = 512 * 1024;
const MAX_INLINE_MSG_BYTES = 512 * 1024;
const MAX_DISPLAY_URL_CHARS = 8192;
const MAX_INITIAL_ATTACHMENTS = 256;
const ZIP_DOWNLOAD_THRESHOLD = 10;
const DOWNLOAD_STAGGER_MS = 150;
const client = new RocketClient();
let currentView = "create";
let currentProgressPct = 0;
let activeAbort = null;
let cachedParams = null;
let lastShareId = "";
let lastGeneratedShareId = "";
let pendingFiles = [];
let canvasProtected = null;
let isProcessingImages = false;
let imageProcessGen = 0;
let isDownloadingAll = false;
let objectUrls = [];
let lightboxItems = [];
let lightboxIndex = 0;
let revealTimers = [];
let toastTimer;
let hasAcknowledgedSaveWarning = false;
let pendingSaveAction = null;
const el = (id) => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node;
};
const errorBanner = el("error-banner");
const typeTabs = el("type-tabs");
const shareIdInput = el("share-id");
const strengthFill = el("strength-fill");
const strengthText = el("strength-text");
const ttlSelect = el("ttl");
const targetUrlInput = el("target-url");
const messageInput = el("message");
const charCount = el("char-count");
const quotaText = el("quota-text");
const urlQuotaText = el("url-quota-text");
const submitBtn = el("submit-btn");
const fileInput = el("file-input");
const dropzone = el("dropzone");
const imgOptBar = el("img-opt-bar");
const lblStripExif = el("lbl-strip-exif");
const cbStripExif = el("cb-strip-exif");
const cbCompressImg = el("cb-compress-img");
const lblCompressImg = el("lbl-compress-img");
const lblCompressText = el("lbl-compress-text");
const createFilesEl = el("create-files");
const shareUrlInput = el("share-url");
const progressLabel = el("progress-label");
const progressPct = el("progress-pct");
const progressFill = el("progress-fill");
function setProgress(pct, label, pulse = false) {
  const clamped = Math.max(currentProgressPct, Math.min(100, Math.round(pct)));
  currentProgressPct = clamped;
  progressLabel.textContent = label;
  progressPct.textContent = `${clamped}%`;
  progressFill.style.width = `${clamped}%`;
  progressFill.classList.toggle("pulse", pulse);
}
function formatHashes(hashes) {
  if (hashes >= 1e6) return `${(hashes / 1e6).toFixed(1)}M hashes`;
  if (hashes >= 1e3) return `${Math.round(hashes / 1e3)}K hashes`;
  return `${hashes} hashes`;
}
function stripShareIdPrefix(raw) {
  const trimmed = raw.trim();
  const hashIdx = trimmed.indexOf("#");
  const part = hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : trimmed;
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}
function updateSessionDialog() {
  const kdf = getKdfEngineStatus();
  el("session-kdf").textContent = kdf === "wasm" ? "Argon2id (WASM)" : "Argon2id (JS fallback)";
  if (cachedParams) {
    el("session-instance").textContent = cachedParams.instanceId;
    el("session-oprf-id").textContent = cachedParams.oprfKey.keyId;
    const p = cachedParams.namespace.pow;
    el("session-pow-bits").textContent = `OPRF=${cachedParams.oprfKey.powBits}, GET=${p.get_bits}, POST=${p.post_base_bits}`;
  } else {
    el("session-instance").textContent = "Not fetched yet";
    el("session-oprf-id").textContent = "-";
    el("session-pow-bits").textContent = "-";
  }
}
async function ensureSessionParams() {
  if (cachedParams) {
    updateSessionDialog();
    return;
  }
  try {
    cachedParams = await client.fetchParams(NAMESPACE, PINNED_INSTANCE_ID || void 0);
    updateSessionDialog();
  } catch {
    updateSessionDialog();
  }
}
function formatUserError(err, context) {
  if (err instanceof RocketApiError) {
    console.warn("[Rocket API]", err.status, err.message);
    switch (err.status) {
      case 400:
        return "Invalid request. Please check your input and try again.";
      case 403:
        return "Request rejected (403 Forbidden).";
      case 404:
        return context === "load" ? "Share not found or already expired." : "Share not found or already expired (404).";
      case 409:
        return context === "create" ? "A share with this Share ID already exists. Choose a different ID." : "Request conflict (409). Please try again.";
      case 413:
        return "Share exceeds the server size limit.";
      case 429:
        return "Too many requests. Please wait a moment and try again.";
      case 500:
        return "Server error. Please try again later.";
      case 503:
        return "Server is temporarily busy. Please try again in a moment.";
      case 507:
        return "Server storage quota is full. Please try again later.";
      default:
        return `Request failed (HTTP ${err.status}).`;
    }
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  if (context === "create") return "Failed to create share.";
  if (context === "delete") return "Delete failed.";
  return "Failed to load share.";
}
function showError(msg, offerPoWRetry = false) {
  if (!msg) {
    errorBanner.hidden = true;
    errorBanner.textContent = "";
    return;
  }
  errorBanner.textContent = msg;
  if (offerPoWRetry) {
    const retryBtn = document.createElement("button");
    retryBtn.type = "button";
    retryBtn.className = "btn-secondary btn-sm squircle mt-xs";
    retryBtn.textContent = "Clear token & retry with PoW";
    retryBtn.onclick = () => {
      setStoredBypassToken("");
      updateBypassStatus();
      showError(null);
      el("create-view").requestSubmit();
    };
    errorBanner.append(document.createElement("br"), retryBtn);
  }
  errorBanner.hidden = false;
}
function getStoredBypassToken() {
  try {
    return localStorage.getItem(BYPASS_STORAGE_KEY)?.trim() ?? "";
  } catch {
    return "";
  }
}
function setStoredBypassToken(token) {
  try {
    if (token) localStorage.setItem(BYPASS_STORAGE_KEY, token);
    else localStorage.removeItem(BYPASS_STORAGE_KEY);
  } catch {
  }
}
function updateBypassStatus(remaining) {
  const token = getStoredBypassToken();
  const statusEl = el("bypass-remaining");
  if (!token) {
    statusEl.textContent = "No token saved.";
  } else if (remaining !== void 0) {
    statusEl.textContent = `Token saved. Remaining uses: ${remaining}`;
  } else {
    statusEl.textContent = "Token saved in localStorage.";
  }
}
function showToast(msg = "Copied to clipboard") {
  const toast = el("copy-toast");
  toast.textContent = msg;
  toast.showPopover?.();
  if (toastTimer !== void 0) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.hidePopover?.(), 1800);
}
function revokeObjectUrls() {
  for (const url of objectUrls) URL.revokeObjectURL(url);
  objectUrls = [];
}
function clearRevealTimers() {
  for (const id of revealTimers) window.clearTimeout(id);
  revealTimers = [];
}
function clearDecryptedViewState() {
  clearRevealTimers();
  revokeObjectUrls();
  hasAcknowledgedSaveWarning = false;
  pendingSaveAction = null;
  isDownloadingAll = false;
  lastShareId = "";
  lightboxItems = [];
  lightboxIndex = 0;
  el("view-stream-banner").hidden = true;
  el("view-url-box").hidden = true;
  el("view-msg-box").hidden = true;
  el("view-att-box").hidden = true;
  el("view-files").innerHTML = "";
  const warnDetail = el("save-warn-detail");
  warnDetail.textContent = "";
  warnDetail.hidden = true;
  for (const id of ["dlg-lightbox", "dlg-text", "save-warn-dialog"]) {
    const dlg = el(id);
    if (dlg.open) dlg.close();
  }
  const viewMsgEl = el("view-msg");
  viewMsgEl.value = "";
  viewMsgEl.placeholder = "";
  viewMsgEl.classList.remove("empty-share");
  el("copy-msg-btn").disabled = false;
  document.getElementById("download-msg-btn")?.remove();
  el("view-url").value = "";
  const openLink = el("open-url-link");
  openLink.removeAttribute("href");
  openLink.hidden = true;
  openLink.textContent = "Open";
  const warnEl = el("view-url-warn");
  warnEl.textContent = "";
  warnEl.hidden = true;
  shareUrlInput.value = "";
  el("txt-body").textContent = "";
  el("txt-title").textContent = "";
  const lbImg = el("lb-img");
  lbImg.removeAttribute("src");
  lbImg.alt = "";
  el("lb-title").textContent = "";
  el("lb-counter").textContent = "";
  el("view-files").innerHTML = "";
  const dlAllBtn = el("download-all-btn");
  dlAllBtn.onclick = null;
  dlAllBtn.textContent = "Download all";
  dlAllBtn.disabled = false;
  el("txt-save").onclick = null;
  el("lb-save").onclick = null;
}
function ensureLightboxItemUrl(item) {
  if (item.url) return item.url;
  const copy = new Uint8Array(item.data.byteLength);
  copy.set(item.data);
  const url = URL.createObjectURL(new Blob([copy], { type: item.mime }));
  item.url = url;
  objectUrls.push(url);
  return url;
}
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
function fileExtension(name) {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot + 1).toLowerCase() : "";
}
function setView(view) {
  currentView = view;
  if (view === "progress") {
    currentProgressPct = 0;
  }
  const map = {
    create: "create-view",
    uploaded: "uploaded-view",
    view: "read-view",
    progress: "progress-view",
    deleted: "deleted-view"
  };
  for (const [k, id] of Object.entries(map)) {
    const panel = el(id);
    const show = k === view;
    panel.hidden = !show;
    if (show) {
      panel.classList.add("entering");
      requestAnimationFrame(() => panel.classList.remove("entering"));
    }
  }
  typeTabs.hidden = view !== "create";
}
function updateStrength() {
  const trimmed = shareIdInput.value.replace(/^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g, "");
  if (trimmed.length > 0 && !isUriUnreserved(trimmed)) {
    strengthFill.dataset.level = "weak";
    strengthText.textContent = "Use A-Z 0-9 - _ . ~";
    shareIdInput.setCustomValidity("Only URI-safe characters (A-Z, a-z, 0-9, -, _, ., ~) are allowed.");
    return;
  }
  try {
    const isGenerated = lastGeneratedShareId.length > 0 && shareIdInput.value === lastGeneratedShareId;
    const parsed = parseShareId(shareIdInput.value, { isGenerated });
    const bits = Math.round(parsed.entropyBits);
    strengthFill.dataset.level = bits < 40 ? "weak" : bits < 60 ? "fair" : "strong";
    strengthText.textContent = parsed.isCrockford ? `${bits} bits` : `~${bits} bits`;
    shareIdInput.setCustomValidity("");
  } catch (err) {
    strengthFill.dataset.level = "weak";
    const msg = err instanceof Error ? err.message : "Invalid Share ID";
    strengthText.textContent = "Too short";
    shareIdInput.setCustomValidity(msg);
  }
}
function estimateTotalShareBytes() {
  const isUrl = typeTabs.querySelector('[aria-selected="true"]')?.getAttribute("data-kind") === "url";
  let innerLen;
  if (isUrl) {
    const url = targetUrlInput.value.trim();
    if (url.length === 0) return 0;
    innerLen = 1 + 4 + utf8Encode(url).byteLength;
  } else {
    if (pendingFiles.length === 0 && messageInput.value.length === 0) return 0;
    innerLen = 1 + 4 + utf8Encode(messageInput.value).byteLength + 2;
    for (const f of pendingFiles) {
      innerLen += 2 + utf8Encode(f.outName).byteLength + 8 + f.outBytes.byteLength;
    }
  }
  const unpaddedLen = 8 + innerLen;
  const chunks = Math.max(1, Math.ceil(unpaddedLen / CHUNK_SIZE));
  return unpaddedLen + HEADER_SIZE + chunks * (4 + GCM_TAG_SIZE);
}
function updateSizeCounter() {
  const total = estimateTotalShareBytes();
  const over = total > MAX_ROCKET_PAYLOAD_BYTES;
  const text = `${formatBytes(total)} / 96 MiB`;
  quotaText.textContent = text;
  urlQuotaText.textContent = text;
  quotaText.classList.toggle("warn-text", over);
  urlQuotaText.classList.toggle("warn-text", over);
  submitBtn.disabled = over || isProcessingImages;
  if (over) {
    showError("Estimated encrypted share size exceeds the 96 MiB limit.");
  } else if (errorBanner.textContent === "Estimated encrypted share size exceeds the 96 MiB limit.") {
    showError(null);
  }
}
function mimeForImageExt(ext) {
  if (ext === "jpg" || ext === "jpeg") return "image/jpeg";
  if (ext === "png") return "image/png";
  return "image/webp";
}
function replaceExt(name, newExt) {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? `${name.slice(0, dot)}.${newExt}` : `${name}.${newExt}`;
}
function setImageControlsDisabled(disabled) {
  cbStripExif.disabled = disabled;
  lblStripExif.classList.toggle("disabled", disabled);
  fileInput.disabled = disabled;
  dropzone.classList.toggle("disabled", disabled);
  dropzone.setAttribute("aria-disabled", String(disabled));
  if (canvasProtected) {
    cbCompressImg.disabled = true;
    lblCompressImg.classList.add("disabled");
  } else {
    cbCompressImg.disabled = disabled;
    lblCompressImg.classList.toggle("disabled", disabled);
  }
  submitBtn.disabled = disabled || estimateTotalShareBytes() > MAX_ROCKET_PAYLOAD_BYTES;
}
function syncImageOptionsVisibility() {
  const hasSupportedImg = pendingFiles.some((f) => PROCESSABLE_IMG_EXTS.has(fileExtension(f.rawName)));
  imgOptBar.hidden = !hasSupportedImg;
  if (!hasSupportedImg) return;
  if (canvasProtected === null) {
    canvasProtected = detectCanvasFingerprintProtection();
  }
  if (canvasProtected) {
    cbCompressImg.checked = false;
    cbCompressImg.disabled = true;
    lblCompressImg.classList.add("disabled");
    lblCompressImg.title = "Canvas access disabled";
  } else {
    cbCompressImg.disabled = isProcessingImages;
    lblCompressImg.classList.toggle("disabled", isProcessingImages);
    lblCompressImg.removeAttribute("title");
  }
  cbStripExif.disabled = isProcessingImages;
  lblStripExif.classList.toggle("disabled", isProcessingImages);
}
async function processQueuedImages() {
  const myGen = ++imageProcessGen;
  syncImageOptionsVisibility();
  const strip = cbStripExif.checked;
  const compress = cbCompressImg.checked && !canvasProtected;
  const targets = pendingFiles.filter((f) => PROCESSABLE_IMG_EXTS.has(fileExtension(f.rawName)));
  isProcessingImages = true;
  setImageControlsDisabled(true);
  if (compress && targets.length > 0) {
    lblCompressText.textContent = "Compressing... (0%)";
  }
  let doneCount = 0;
  const failedFiles = [];
  const workItems = [];
  try {
    for (const item of pendingFiles) {
      const ext = fileExtension(item.rawName);
      if (!PROCESSABLE_IMG_EXTS.has(ext) || !strip && !compress) {
        item.outName = item.rawName;
        item.outBytes = item.rawBytes;
        item.exifStripped = false;
        item.compressed = false;
      } else {
        workItems.push(item);
      }
    }
    const CONCURRENCY = 3;
    let nextIdx = 0;
    const workerCount = Math.min(CONCURRENCY, workItems.length);
    const runWorker = async () => {
      while (nextIdx < workItems.length) {
        if (myGen !== imageProcessGen) return;
        const item = workItems[nextIdx++];
        const ext = fileExtension(item.rawName);
        let bytes = item.rawBytes;
        let outName = item.rawName;
        let exifStripped = false;
        let compressed = false;
        try {
          if (strip) {
            const stripped = stripImageMetadata(bytes);
            bytes = stripped.bytes;
            exifStripped = stripped.stripped;
          }
          if (compress) {
            try {
              const res = await compressImageViaCanvas(bytes, mimeForImageExt(ext));
              if (myGen !== imageProcessGen) return;
              if (res.compressed) {
                bytes = res.bytes;
                compressed = true;
                if (res.mime === "image/webp") outName = replaceExt(outName, "webp");
                else if (res.mime === "image/jpeg") outName = replaceExt(outName, "jpg");
              }
            } catch (err) {
              if (myGen !== imageProcessGen) return;
              const reason = err instanceof Error ? err.message : "compression error";
              failedFiles.push(`${item.rawName} (${reason})`);
            }
          }
          if (myGen !== imageProcessGen) return;
          item.outName = outName;
          item.outBytes = bytes;
          item.exifStripped = exifStripped;
          item.compressed = compressed;
        } catch (err) {
          if (myGen !== imageProcessGen) return;
          item.outName = item.rawName;
          item.outBytes = item.rawBytes;
          item.exifStripped = false;
          item.compressed = false;
          const reason = err instanceof Error ? err.message : "processing error";
          failedFiles.push(`${item.rawName} (${reason})`);
        }
        if (myGen === imageProcessGen && compress && targets.length > 0) {
          doneCount += 1;
          const pct = Math.round(doneCount / targets.length * 100);
          lblCompressText.textContent = `Compressing... (${pct}%)`;
        }
      }
    };
    await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
    if (myGen === imageProcessGen && failedFiles.length > 0) {
      showError(`Image processing failed for: ${failedFiles.join(", ")}. Kept safe fallback file(s).`);
    }
  } finally {
    if (myGen === imageProcessGen) {
      isProcessingImages = false;
      lblCompressText.textContent = "Compress images";
      setImageControlsDisabled(false);
      renderCreateFiles();
    }
  }
}
function renderCreateFiles() {
  syncImageOptionsVisibility();
  createFilesEl.innerHTML = "";
  for (let i = 0; i < pendingFiles.length; i++) {
    const file = pendingFiles[i];
    const item = document.createElement("div");
    item.className = "file-item squircle";
    const row = document.createElement("div");
    row.className = "file-row";
    const meta = document.createElement("div");
    meta.className = "file-meta";
    const nameEl = document.createElement("span");
    nameEl.className = "file-name";
    nameEl.textContent = file.outName;
    nameEl.title = file.outName;
    const sub = document.createElement("div");
    sub.className = "file-sub";
    if (file.compressed) {
      const pill = document.createElement("span");
      pill.className = "pill ok";
      pill.textContent = `${formatBytes(file.rawBytes.byteLength)} -> ${formatBytes(file.outBytes.byteLength)}`;
      sub.appendChild(pill);
    } else {
      const sizeEl = document.createElement("span");
      sizeEl.className = "file-size";
      sizeEl.textContent = formatBytes(file.outBytes.byteLength);
      sub.appendChild(sizeEl);
    }
    if (file.exifStripped) {
      const pill = document.createElement("span");
      pill.className = "pill ok";
      pill.textContent = "EXIF stripped";
      sub.appendChild(pill);
    }
    meta.append(nameEl, sub);
    row.appendChild(meta);
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "icon-btn";
    rm.setAttribute("aria-label", `Remove ${file.outName}`);
    rm.textContent = "\xD7";
    rm.onclick = () => {
      pendingFiles.splice(i, 1);
      renderCreateFiles();
    };
    row.appendChild(rm);
    item.appendChild(row);
    createFilesEl.appendChild(item);
  }
  createFilesEl.hidden = pendingFiles.length === 0;
  updateSizeCounter();
}
async function addFiles(list) {
  if (!list || list.length === 0 || isProcessingImages) return;
  for (const f of Array.from(list)) {
    const rawBytes = new Uint8Array(await f.arrayBuffer());
    pendingFiles.push({
      rawName: f.name,
      rawBytes,
      outName: f.name,
      outBytes: rawBytes,
      exifStripped: false,
      compressed: false
    });
  }
  await processQueuedImages();
}
function downloadBlob(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = sanitizeFilename(name);
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 6e4);
}
function downloadBytes(name, bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  downloadBlob(name, new Blob([copy], { type: "application/octet-stream" }));
}
function requestSafeDownload(action, detailWarning) {
  const warnDetail = el("save-warn-detail");
  if (detailWarning) {
    warnDetail.textContent = detailWarning;
    warnDetail.hidden = false;
    pendingSaveAction = action;
    el("save-warn-dialog").showModal();
    return;
  }
  warnDetail.textContent = "";
  warnDetail.hidden = true;
  if (hasAcknowledgedSaveWarning) {
    action();
    return;
  }
  pendingSaveAction = action;
  el("save-warn-dialog").showModal();
}
async function deriveKeysForShareId(rawShareId, signal, onStage, onOprfPowProgress) {
  const normalized = normalizeShareId(rawShareId);
  const params = await client.fetchParams(NAMESPACE, PINNED_INSTANCE_ID || void 0, signal);
  cachedParams = params;
  updateSessionDialog();
  if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
  onStage?.("kdf");
  const pre = await derivePreKey(normalized, params.instanceId);
  updateSessionDialog();
  if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
  onStage?.("oprf");
  const h = await hashToOprfGroup(pre, params.instanceId, params.oprfKey);
  const { bBytes, r } = blindOprfInput(h, params.oprfKey);
  let oprfPowHeader;
  if (params.oprfKey.powBits > 0) {
    const keySlot = await sha256(bBytes);
    oprfPowHeader = (await solvePowAsync({
      namespace: NAMESPACE,
      op: "O",
      keySlot,
      bits: params.oprfKey.powBits,
      instanceId: params.instanceId,
      powEpoch: params.powEpoch,
      sizeBucket: 10,
      clockOffsetSec: params.clockOffsetSec,
      onProgress: onOprfPowProgress ?? (({ hashes, expected }) => {
        if (signal?.aborted) return;
        const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
        setProgress(30 + 12 * frac, `Solving OPRF proof-of-work... (${formatHashes(hashes)})`);
      }),
      ...signal ? { signal } : {}
    })).header;
  }
  if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
  const sBlind = await client.evaluateOprf(bBytes, params.oprfKey.keyId, oprfPowHeader, signal);
  const oprfOut = unblindOprfOutput(sBlind, r, h, params.oprfKey);
  const keys = await deriveMasterAndSubkeys(pre, oprfOut, params.instanceId, NAMESPACE);
  return { params, keys, normalized };
}
async function handleCreateSubmit(e) {
  e.preventDefault();
  showError(null);
  activeAbort?.abort();
  const controller = new AbortController();
  activeAbort = controller;
  const { signal } = controller;
  const isUrl = el("type-tabs").querySelector('[aria-selected="true"]')?.getAttribute("data-kind") === "url";
  const rawId = shareIdInput.value;
  const ttlSec = Number(ttlSelect.value) || 600;
  try {
    normalizeShareId(rawId);
  } catch (err) {
    showError(err instanceof Error ? err.message : "Invalid Share ID");
    return;
  }
  setView("progress");
  const bypassToken = getStoredBypassToken();
  setProgress(15, "Deriving key (Argon2id)...", true);
  const stageProgress = {
    kdf: [15, "Deriving key (Argon2id)...", true],
    encrypt: [35, "Compressing & encrypting...", false],
    oprf: [45, "Hardening key (OPRF)...", true],
    pow: [60, "Solving proof-of-work...", false],
    upload: [90, "Uploading...", true]
  };
  try {
    let result;
    if (isUrl) {
      const url = targetUrlInput.value.trim();
      if (!url) throw new Error("Please enter a destination URL.");
      result = await createRocketShare({
        client,
        payload: { type: 1, url },
        shareId: rawId,
        namespace: NAMESPACE,
        ttlSec,
        ...PINNED_INSTANCE_ID ? { expectedInstanceId: PINNED_INSTANCE_ID } : {},
        ...bypassToken ? { bypassToken } : {},
        onProgress: (stage) => {
          if (signal.aborted) return;
          const [pct, lbl, pulse] = stageProgress[stage];
          setProgress(pct, lbl, pulse);
        },
        onPowProgress: ({ hashes, expected }) => {
          if (signal.aborted) return;
          const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
          setProgress(65 + 24 * frac, `Solving proof-of-work... (${formatHashes(hashes)})`);
        },
        signal
      });
    } else {
      const attachments = pendingFiles.map((f) => ({
        name: f.outName,
        data: f.outBytes
      }));
      if (estimateTotalShareBytes() > MAX_ROCKET_PAYLOAD_BYTES) {
        throw new Error("Estimated encrypted share size exceeds the 96 MiB Rocket limit.");
      }
      result = await createRocketShare({
        client,
        payload: { type: 2, message: messageInput.value, attachments },
        shareId: rawId,
        namespace: NAMESPACE,
        ttlSec,
        ...PINNED_INSTANCE_ID ? { expectedInstanceId: PINNED_INSTANCE_ID } : {},
        ...bypassToken ? { bypassToken } : {},
        onProgress: (stage) => {
          if (signal.aborted) return;
          const [pct, lbl, pulse] = stageProgress[stage];
          setProgress(pct, lbl, pulse);
        },
        onPowProgress: ({ hashes, expected }) => {
          if (signal.aborted) return;
          const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
          setProgress(65 + 24 * frac, `Solving proof-of-work... (${formatHashes(hashes)})`);
        },
        signal
      });
    }
    if (signal.aborted) {
      if (activeAbort === controller) {
        setView("create");
        showError("Upload completed just as cancellation was requested; the share is live on the server.");
      }
      return;
    }
    setProgress(100, "Done");
    updateSessionDialog();
    if (result.bypassRemaining !== void 0) {
      updateBypassStatus(result.bypassRemaining);
    }
    lastShareId = result.shareId;
    const link = `${window.location.origin}${window.location.pathname}#${encodeURIComponent(result.shareId)}`;
    clearCreateFormInputs();
    shareUrlInput.value = link;
    setView("uploaded");
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError" || controller.signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    if (activeAbort === controller) {
      setView("create");
      if (bypassToken && err instanceof RocketApiError && err.status === 403) {
        console.warn("[Rocket API]", err.status, err.message);
        showError("Bypass token rejected or exhausted (403). Clear the token or retry with normal PoW.", true);
      } else {
        showError(formatUserError(err, "create"));
      }
    }
  }
}
async function loadShare(rawId) {
  showError(null);
  clearRevealTimers();
  revokeObjectUrls();
  clearDecryptedViewState();
  activeAbort?.abort();
  const controller = new AbortController();
  activeAbort = controller;
  const { signal } = controller;
  setView("progress");
  setProgress(15, "Deriving key (Argon2id)...", true);
  try {
    const { params, keys, normalized } = await deriveKeysForShareId(
      rawId,
      signal,
      (stage) => {
        if (signal.aborted) return;
        if (stage === "kdf") setProgress(15, "Deriving key (Argon2id)...", true);
        else setProgress(30, "Hardening key (OPRF)...", true);
      },
      ({ hashes, expected }) => {
        if (signal.aborted) return;
        const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
        setProgress(30 + 12 * frac, `Hardening key (OPRF PoW: ${formatHashes(hashes)})`);
      }
    );
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    lastShareId = normalized;
    setProgress(45, "Solving access proof-of-work...");
    const powBits = calculatePowBits("G", params.namespace.pow, 10);
    const pow = await solvePowAsync({
      namespace: NAMESPACE,
      op: "G",
      keySlot: keys.lookupKey,
      bits: powBits,
      instanceId: params.instanceId,
      powEpoch: params.powEpoch,
      sizeBucket: 10,
      clockOffsetSec: params.clockOffsetSec,
      onProgress: ({ hashes, expected }) => {
        if (signal.aborted) return;
        const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
        setProgress(45 + 20 * frac, `Solving access proof-of-work... (${formatHashes(hashes)})`);
      },
      signal
    });
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    setProgress(65, "Downloading...");
    const { stream, contentLength } = await client.getObjectStream(NAMESPACE, keys.lookupKey, pow.header, signal);
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    const streamBanner = el("view-stream-banner");
    const streamLabel = el("view-stream-label");
    const urlBox = el("view-url-box");
    const msgBox = el("view-msg-box");
    const attBox = el("view-att-box");
    const viewFiles = el("view-files");
    const dlAllBtn = el("download-all-btn");
    const placeholders = [];
    const gatedButtons = [];
    let streamVerified = false;
    let switchedToView = false;
    let lastDlUiAt = 0;
    let lastDlMb = -1;
    const dec = decryptObjectStream(stream, keys, NAMESPACE, {
      contentLength,
      onDownloadProgress: (rx, total) => {
        if (signal.aborted) return;
        const rxMb = Math.round(rx / (1024 * 1024));
        const isDone = total !== null && total > 0 && rx >= total;
        const now = performance.now();
        if (!isDone && (rxMb === lastDlMb || now - lastDlUiAt < 300)) return;
        lastDlUiAt = now;
        lastDlMb = rxMb;
        const msg = total && total > 0 ? `Downloading & verifying... ${rxMb} / ${Math.round(total / (1024 * 1024))} MB` : `Downloading & verifying... ${rxMb} MB`;
        if (!switchedToView) {
          const pct = total && total > 0 ? 65 + 30 * (rx / total) : 80;
          setProgress(pct, msg, !total);
        } else {
          streamLabel.textContent = msg;
        }
      }
    });
    const { flags } = await dec.header;
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    const compressed = (flags & FLAG_COMPRESSED) !== 0;
    const payload = await unpackEnvelopeStream(
      dec.stream,
      compressed,
      {
        onHeader: (info) => {
          if (signal.aborted || info.type !== 2) return;
          switchedToView = true;
          setView("view");
          streamBanner.hidden = false;
          streamLabel.textContent = "Downloading & verifying...";
          const count = info.attachmentCount ?? 0;
          const viewMsgEl = el("view-msg");
          if (info.message && info.message.length > 0) {
            msgBox.hidden = false;
            viewMsgEl.placeholder = "";
            viewMsgEl.classList.remove("empty-share");
            el("copy-msg-btn").disabled = false;
            const msgBytes = utf8Encode(info.message);
            if (msgBytes.byteLength > MAX_INLINE_MSG_BYTES) {
              viewMsgEl.value = info.message.slice(0, 65536) + `

[Message truncated (${formatBytes(msgBytes.byteLength)} total) - use Download full message below]`;
              const dlMsgBtn = document.createElement("button");
              dlMsgBtn.id = "download-msg-btn";
              dlMsgBtn.type = "button";
              dlMsgBtn.className = "btn-secondary btn-sm squircle mt-xs";
              dlMsgBtn.textContent = `Download full message (${formatBytes(msgBytes.byteLength)})`;
              dlMsgBtn.disabled = true;
              dlMsgBtn.onclick = () => {
                if (!streamVerified) return;
                requestSafeDownload(() => downloadBytes("message.txt", msgBytes));
              };
              gatedButtons.push(dlMsgBtn);
              msgBox.appendChild(dlMsgBtn);
            } else {
              viewMsgEl.value = info.message;
            }
          } else if (count === 0) {
            msgBox.hidden = false;
            viewMsgEl.value = "";
            viewMsgEl.placeholder = "Empty share";
            viewMsgEl.classList.add("empty-share");
            el("copy-msg-btn").disabled = true;
          }
          if (count > 0) {
            attBox.hidden = false;
            dlAllBtn.disabled = true;
            el("att-heading").textContent = `Attachments (${count})`;
            const renderCount = Math.min(count, MAX_INITIAL_ATTACHMENTS);
            for (let i = 0; i < renderCount; i++) {
              const ph = document.createElement("div");
              ph.className = "file-item squircle pending";
              ph.innerHTML = '<div class="file-row"><div class="file-meta"><span class="file-name">Downloading...</span></div></div>';
              viewFiles.appendChild(ph);
              placeholders.push(ph);
            }
            if (count > MAX_INITIAL_ATTACHMENTS) {
              const capNote = document.createElement("div");
              capNote.id = "att-cap-note";
              capNote.className = "hint mt-xs";
              capNote.textContent = `Showing first ${MAX_INITIAL_ATTACHMENTS} of ${count} attachments - use Download all once complete.`;
              viewFiles.appendChild(capNote);
            }
          }
        },
        onAttachmentMeta: (index, meta) => {
          if (signal.aborted) return;
          const ph = placeholders[index];
          if (!ph) return;
          const safeName = sanitizeFilename(meta.name);
          const nameEl = ph.querySelector(".file-name");
          if (nameEl) {
            nameEl.textContent = safeName;
            nameEl.title = safeName;
          }
          const metaDiv = ph.querySelector(".file-meta");
          if (metaDiv && !metaDiv.querySelector(".file-size")) {
            const sizeEl = document.createElement("span");
            sizeEl.className = "file-size";
            sizeEl.textContent = `${formatBytes(meta.size)} (decrypting...)`;
            metaDiv.appendChild(sizeEl);
          }
        },
        onAttachmentComplete: (index, att) => {
          if (signal.aborted) return;
          const item = placeholders[index];
          if (!item) return;
          const safeName = sanitizeFilename(att.name);
          item.classList.remove("pending");
          item.classList.add("reveal");
          const row = item.querySelector(".file-row");
          row.innerHTML = "";
          const ext = fileExtension(safeName);
          const mismatch = checkAttachmentMimeMismatch(safeName, att.data);
          const dims = !mismatch && RASTER_EXTS.has(ext) ? getImageDimensions(att.data) : null;
          const safeRasterMime = dims && isSafeImageDimensions(dims) ? dims.format === "jpeg" ? "image/jpeg" : `image/${dims.format}` : null;
          if (!mismatch && RASTER_EXTS.has(ext) && safeRasterMime) {
            const lbIdx = lightboxItems.length;
            const lbItem = {
              name: safeName,
              data: att.data,
              mime: safeRasterMime,
              url: null
            };
            lightboxItems.push(lbItem);
            const tb = document.createElement("button");
            tb.type = "button";
            tb.className = "thumb-btn";
            tb.title = "Click to reveal or open lightbox";
            tb.disabled = !streamVerified;
            const img = document.createElement("img");
            img.alt = safeName;
            const badge = document.createElement("span");
            badge.className = "thumb-badge";
            badge.textContent = "Show";
            tb.append(img, badge);
            tb.onclick = () => {
              if (!streamVerified) return;
              if (!tb.classList.contains("revealed")) {
                img.src = ensureLightboxItemUrl(lbItem);
                tb.classList.add("revealed");
              } else {
                openLightboxAt(lbIdx);
              }
            };
            if (!streamVerified) gatedButtons.push(tb);
            row.appendChild(tb);
          }
          const meta = document.createElement("div");
          meta.className = "file-meta";
          const nameEl = document.createElement("span");
          nameEl.className = "file-name";
          nameEl.textContent = safeName;
          nameEl.title = safeName;
          const sizeEl = document.createElement("span");
          sizeEl.className = "file-size";
          sizeEl.textContent = formatBytes(att.data.byteLength);
          meta.append(nameEl, sizeEl);
          row.appendChild(meta);
          if (!mismatch && TEXT_EXTS.has(ext) && att.data.byteLength <= MAX_TEXT_PREVIEW_BYTES) {
            const previewBtn = document.createElement("button");
            previewBtn.type = "button";
            previewBtn.className = "btn-secondary btn-sm squircle";
            previewBtn.textContent = "Preview";
            previewBtn.disabled = !streamVerified;
            previewBtn.onclick = () => {
              if (!streamVerified) return;
              el("txt-title").textContent = safeName;
              el("txt-body").textContent = new TextDecoder("utf-8", { fatal: false }).decode(att.data);
              el("txt-save").onclick = () => requestSafeDownload(() => downloadBytes(safeName, att.data));
              el("dlg-text").showModal();
            };
            if (!streamVerified) gatedButtons.push(previewBtn);
            row.appendChild(previewBtn);
          }
          const saveBtn = document.createElement("button");
          saveBtn.type = "button";
          saveBtn.className = "btn-secondary btn-sm squircle";
          saveBtn.textContent = "Save";
          saveBtn.disabled = !streamVerified;
          saveBtn.onclick = () => {
            if (!streamVerified) return;
            requestSafeDownload(
              () => downloadBytes(safeName, att.data),
              mismatch ? `Warning: ${mismatch.warning}` : void 0
            );
          };
          if (!streamVerified) gatedButtons.push(saveBtn);
          row.appendChild(saveBtn);
          if (mismatch) {
            const pill = document.createElement("div");
            pill.className = "warn-pill";
            pill.textContent = `Blocked preview: ${mismatch.warning}`;
            item.appendChild(pill);
          }
        }
      },
      signal
    );
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    streamVerified = true;
    streamBanner.hidden = true;
    for (const btn of gatedButtons) {
      btn.disabled = false;
    }
    setProgress(100, "Done");
    if (payload.type === 1) {
      setView("view");
      urlBox.hidden = false;
      const viewUrlInput = el("view-url");
      const openLink = el("open-url-link");
      const warnEl = el("view-url-warn");
      let safeHref = null;
      let safeHost = "";
      let blockReason = "";
      let detectedScheme = "invalid URL";
      try {
        const parsed = new URL(payload.url);
        detectedScheme = parsed.protocol;
        if (parsed.username || parsed.password) {
          blockReason = "Unsafe URL blocked: embedded credentials (username/password) are not allowed.";
        } else if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          safeHref = parsed.href;
          safeHost = parsed.host;
        }
      } catch {
        const schemeMatch = payload.url.slice(0, 64).trim().match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
        if (schemeMatch?.[1]) detectedScheme = schemeMatch[1].toLowerCase();
      }
      const displaySource = safeHref ?? payload.url;
      viewUrlInput.value = displaySource.length > MAX_DISPLAY_URL_CHARS ? `${displaySource.slice(0, MAX_DISPLAY_URL_CHARS)}...` : displaySource;
      if (safeHref) {
        warnEl.hidden = true;
        warnEl.textContent = "";
        openLink.href = safeHref;
        openLink.textContent = `Open (${safeHost})`;
        openLink.hidden = false;
      } else {
        openLink.removeAttribute("href");
        openLink.hidden = true;
        openLink.textContent = "Open";
        warnEl.textContent = blockReason || `Unsafe URL blocked (${detectedScheme}): scripts and non-web links are not allowed.`;
        warnEl.hidden = false;
      }
      return;
    }
    if (payload.attachments.length > 0) {
      dlAllBtn.disabled = false;
      dlAllBtn.textContent = payload.attachments.length > ZIP_DOWNLOAD_THRESHOLD ? "Download all (.zip)" : "Download all";
      dlAllBtn.onclick = () => {
        if (isDownloadingAll) return;
        let riskyCount = 0;
        for (const att of payload.attachments) {
          if (checkAttachmentMimeMismatch(sanitizeFilename(att.name), att.data) !== null) {
            riskyCount += 1;
          }
        }
        const summaryWarning = riskyCount > 0 ? `Warning: ${riskyCount} of ${payload.attachments.length} attachment(s) have risky extensions or mismatched file headers.` : void 0;
        requestSafeDownload(() => {
          if (isDownloadingAll) return;
          isDownloadingAll = true;
          dlAllBtn.disabled = true;
          if (payload.attachments.length > ZIP_DOWNLOAD_THRESHOLD) {
            try {
              const zipBlob = buildStoreZipBlob(payload.attachments);
              const zipName = lastShareId ? `rocket-${sanitizeFilename(lastShareId)}.zip` : "rocket-share.zip";
              downloadBlob(zipName, zipBlob);
            } finally {
              isDownloadingAll = false;
              dlAllBtn.disabled = false;
            }
            return;
          }
          const totalCount = payload.attachments.length;
          payload.attachments.forEach((att, i) => {
            const dlTimer = window.setTimeout(() => {
              if (signal.aborted) {
                isDownloadingAll = false;
                return;
              }
              downloadBytes(att.name, att.data);
              if (i === totalCount - 1) {
                isDownloadingAll = false;
                dlAllBtn.disabled = false;
              }
            }, i * DOWNLOAD_STAGGER_MS);
            revealTimers.push(dlTimer);
          });
        }, summaryWarning);
      };
    }
  } catch (err) {
    const wasAborted = err instanceof DOMException && err.name === "AbortError" || controller.signal.aborted;
    controller.abort();
    if (activeAbort === controller) {
      clearDecryptedViewState();
    }
    if (wasAborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    if (activeAbort === controller) {
      setView("create");
      showError(formatUserError(err, "load"));
    }
  }
}
async function handleDeleteSubmit(e) {
  e.preventDefault();
  const statusEl = el("del-status");
  const submitDelBtn = el("del-submit");
  const cancelDelBtn = el("del-cancel");
  const delInput = el("del-id");
  const rawId = stripShareIdPrefix(delInput.value);
  delInput.value = rawId;
  try {
    normalizeShareId(rawId);
  } catch (err) {
    statusEl.textContent = err instanceof Error ? err.message : "Invalid Share ID.";
    return;
  }
  submitDelBtn.disabled = true;
  cancelDelBtn.disabled = true;
  statusEl.textContent = "";
  el("dlg-delete").close();
  showError(null);
  activeAbort?.abort();
  const controller = new AbortController();
  activeAbort = controller;
  const { signal } = controller;
  setView("progress");
  setProgress(15, "Deriving delete credentials...", true);
  try {
    const { params, keys } = await deriveKeysForShareId(
      rawId,
      signal,
      (stage) => {
        if (signal.aborted) return;
        if (stage === "kdf") setProgress(15, "Deriving delete credentials...", true);
        else setProgress(30, "Hardening key (OPRF)...", true);
      },
      ({ hashes, expected }) => {
        if (signal.aborted) return;
        const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
        setProgress(30 + 12 * frac, `Hardening key (OPRF PoW: ${formatHashes(hashes)})`);
      }
    );
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    setProgress(45, "Solving delete proof-of-work...");
    const powBits = calculatePowBits("D", params.namespace.pow, 10);
    const pow = await solvePowAsync({
      namespace: NAMESPACE,
      op: "D",
      keySlot: keys.lookupKey,
      bits: powBits,
      instanceId: params.instanceId,
      powEpoch: params.powEpoch,
      sizeBucket: 10,
      clockOffsetSec: params.clockOffsetSec,
      onProgress: ({ hashes, expected }) => {
        if (signal.aborted) return;
        const frac = 1 - Math.exp(-hashes / Math.max(1, expected));
        setProgress(45 + 45 * frac, `Solving delete proof-of-work... (${formatHashes(hashes)})`);
      },
      signal
    });
    if (signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    setProgress(92, "Deleting share...", true);
    await client.deleteObject(NAMESPACE, keys.lookupKey, pow.header, {
      deleteToken: keys.deleteToken,
      signal
    });
    if (signal.aborted) {
      if (activeAbort === controller) {
        setView("create");
        showError("Delete completed just as cancellation was requested.");
      }
      return;
    }
    setProgress(100, "Done");
    setView("deleted");
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError" || controller.signal.aborted) {
      if (activeAbort === controller) setView("create");
      return;
    }
    if (activeAbort === controller) {
      setView("create");
      showError(formatUserError(err, "delete"));
    }
  } finally {
    submitDelBtn.disabled = false;
    cancelDelBtn.disabled = false;
  }
}
function openLightboxAt(idx) {
  if (lightboxItems.length === 0) return;
  lightboxIndex = (idx % lightboxItems.length + lightboxItems.length) % lightboxItems.length;
  const item = lightboxItems[lightboxIndex];
  el("lb-title").textContent = item.name;
  el("lb-counter").textContent = lightboxItems.length > 1 ? `${lightboxIndex + 1} / ${lightboxItems.length}` : "";
  el("lb-img").src = ensureLightboxItemUrl(item);
  el("lb-img").alt = item.name;
  el("lb-prev").hidden = lightboxItems.length <= 1;
  el("lb-next").hidden = lightboxItems.length <= 1;
  el("lb-save").onclick = () => requestSafeDownload(() => downloadBytes(item.name, item.data));
  const dlg = el("dlg-lightbox");
  if (!dlg.open) dlg.showModal();
}
el("lb-prev").addEventListener("click", () => openLightboxAt(lightboxIndex - 1));
el("lb-next").addEventListener("click", () => openLightboxAt(lightboxIndex + 1));
const lbDlg = el("dlg-lightbox");
lbDlg.addEventListener("keydown", (e) => {
  if (!lbDlg.open || lightboxItems.length <= 1) return;
  if (e.key === "ArrowLeft") {
    e.preventDefault();
    openLightboxAt(lightboxIndex - 1);
  } else if (e.key === "ArrowRight") {
    e.preventDefault();
    openLightboxAt(lightboxIndex + 1);
  }
});
let swipeStartX = null;
const lbStage = el("lb-stage");
lbStage.addEventListener("touchstart", (e) => {
  swipeStartX = e.touches[0]?.clientX ?? null;
}, { passive: true });
lbStage.addEventListener("touchend", (e) => {
  if (swipeStartX === null || lightboxItems.length <= 1) return;
  const endX = e.changedTouches[0]?.clientX ?? swipeStartX;
  const dx = endX - swipeStartX;
  swipeStartX = null;
  if (Math.abs(dx) >= 40) {
    openLightboxAt(dx < 0 ? lightboxIndex + 1 : lightboxIndex - 1);
  }
}, { passive: true });
function clearCreateFormInputs() {
  pendingFiles = [];
  cbStripExif.checked = false;
  cbCompressImg.checked = false;
  imgOptBar.hidden = true;
  fileInput.value = "";
  messageInput.value = "";
  charCount.textContent = "0 chars";
  targetUrlInput.value = "";
  renderCreateFiles();
  lastGeneratedShareId = generateShareId(80);
  shareIdInput.value = lastGeneratedShareId;
  updateStrength();
}
function resetToCreate() {
  activeAbort?.abort();
  clearRevealTimers();
  revokeObjectUrls();
  clearDecryptedViewState();
  showError(null);
  clearCreateFormInputs();
  if (window.location.hash) {
    history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  setView("create");
}
const themeBtn = el("theme-toggle");
themeBtn.addEventListener("click", () => {
  const root = document.documentElement;
  const next = root.dataset.theme === "light" ? "dark" : "light";
  if (next === "light") root.dataset.theme = "light";
  else delete root.dataset.theme;
  themeBtn.textContent = `Theme: ${next === "light" ? "Light" : "Dark"}`;
});
typeTabs.querySelectorAll("button").forEach((btn) => {
  btn.addEventListener("click", () => {
    typeTabs.querySelectorAll("button").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
    const isUrl = btn.getAttribute("data-kind") === "url";
    el("panel-url").hidden = !isUrl;
    el("panel-msg").hidden = isUrl;
    updateSizeCounter();
  });
});
shareIdInput.addEventListener("input", updateStrength);
el("regen-id").addEventListener("click", () => {
  lastGeneratedShareId = generateShareId(80);
  shareIdInput.value = lastGeneratedShareId;
  updateStrength();
});
messageInput.addEventListener("input", () => {
  charCount.textContent = `${messageInput.value.length.toLocaleString()} chars`;
  updateSizeCounter();
});
targetUrlInput.addEventListener("input", updateSizeCounter);
fileInput.addEventListener("change", () => {
  void addFiles(fileInput.files);
  fileInput.value = "";
});
cbStripExif.addEventListener("change", () => void processQueuedImages());
cbCompressImg.addEventListener("change", () => void processQueuedImages());
["dragenter", "dragover"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
});
["dragleave", "drop"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
  });
});
dropzone.addEventListener("drop", (e) => {
  if (isProcessingImages) return;
  void addFiles(e.dataTransfer?.files ?? null);
});
el("del-id").addEventListener("input", (e) => {
  const input = e.currentTarget;
  if (input.value.includes("#")) {
    input.value = stripShareIdPrefix(input.value);
  }
});
el("create-view").addEventListener("submit", (e) => void handleCreateSubmit(e));
el("delete-form").addEventListener("submit", (e) => void handleDeleteSubmit(e));
el("cancel-progress").addEventListener("click", () => activeAbort?.abort());
el("brand-reset").addEventListener("click", resetToCreate);
el("new-after-upload").addEventListener("click", resetToCreate);
el("new-after-view").addEventListener("click", resetToCreate);
el("new-after-delete").addEventListener("click", resetToCreate);
el("copy-link-btn").addEventListener("click", () => {
  void navigator.clipboard?.writeText(shareUrlInput.value);
  showToast("Share link copied");
});
el("copy-url-btn").addEventListener("click", () => {
  void navigator.clipboard?.writeText(el("view-url").value);
  showToast("URL copied");
});
el("copy-msg-btn").addEventListener("click", () => {
  void navigator.clipboard?.writeText(el("view-msg").value);
  showToast("Message copied");
});
el("open-session").addEventListener("click", () => {
  updateSessionDialog();
  el("session-dialog").showModal();
  void ensureSessionParams();
});
el("save-warn-confirm").addEventListener("click", () => {
  hasAcknowledgedSaveWarning = true;
  el("save-warn-dialog").close();
  const act = pendingSaveAction;
  pendingSaveAction = null;
  act?.();
});
el("open-terms").addEventListener("click", () => el("dlg-terms").showModal());
el("open-privacy").addEventListener("click", () => el("dlg-privacy").showModal());
el("open-report").addEventListener("click", () => {
  el("del-id").value = currentView === "view" || currentView === "uploaded" ? lastShareId : "";
  el("del-status").textContent = "";
  el("dlg-delete").showModal();
});
document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
  btn.addEventListener("click", () => btn.closest("dialog")?.close());
});
function readHashShareId() {
  if (window.location.hash.length <= 1) return null;
  const rawHash = window.location.hash.slice(1);
  history.replaceState(null, "", window.location.pathname + window.location.search);
  try {
    return decodeURIComponent(rawHash);
  } catch {
    showError("Malformed share link.");
    return null;
  }
}
let versionClicks = 0;
let versionClickTimer;
function openBypassDialog() {
  el("bypass-token-input").value = getStoredBypassToken();
  updateBypassStatus();
  el("bypass-dialog").showModal();
}
el("version-tag").addEventListener("click", (e) => {
  if (e.shiftKey) {
    versionClicks = 0;
    openBypassDialog();
    return;
  }
  versionClicks += 1;
  if (versionClickTimer !== void 0) window.clearTimeout(versionClickTimer);
  if (versionClicks >= 5) {
    versionClicks = 0;
    openBypassDialog();
  } else {
    versionClickTimer = window.setTimeout(() => {
      versionClicks = 0;
    }, 1500);
  }
});
el("bypass-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const token = el("bypass-token-input").value.trim();
  setStoredBypassToken(token);
  updateBypassStatus();
  el("bypass-dialog").close();
  showToast(token ? "Bypass token saved" : "Bypass token cleared");
});
el("bypass-clear").addEventListener("click", () => {
  el("bypass-token-input").value = "";
  setStoredBypassToken("");
  updateBypassStatus();
});
function handleFragmentNavigation() {
  const hashId = readHashShareId();
  if (hashId !== null) {
    void loadShare(hashId);
  }
}
window.addEventListener("hashchange", handleFragmentNavigation);
window.addEventListener("popstate", handleFragmentNavigation);
window.addEventListener("pageshow", (e) => {
  if (e.persisted && currentView === "create" && window.location.hash.length <= 1) {
    clearCreateFormInputs();
  }
});
void ensureSessionParams();
const initialHashId = readHashShareId();
if (initialHashId !== null) {
  void loadShare(initialHashId);
} else {
  clearCreateFormInputs();
  setView("create");
}
