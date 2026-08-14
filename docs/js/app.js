import {
  DecryptError,
  HandshakeError,
  MemorySession,
  ProtocolError,
  SessionError,
  bytesToHex,
  decodeBlob,
  hexToBytes,
  utf8Decode,
  utf8Encode,
} from "./dxl.js";

const $ = (id) => document.getElementById(id);

// Every field that can hold plaintext, key material, or handshake bytes.
// Cleared together whenever the session ends or the page goes away, so the
// browser's session-restore machinery has nothing to write to disk.
const SENSITIVE_FIELDS = [
  "initiator-public",
  "my-public",
  "peer-public",
  "plaintext",
  "ciphertext",
  "ciphertext-in",
  "decrypted",
];

let session = null;

function setStatus(text, kind = "") {
  const el = $("status");
  el.textContent = text;
  el.dataset.kind = kind;
}

function show(id, on) {
  $(id).hidden = !on;
}

function clearSensitiveFields() {
  for (const id of SENSITIVE_FIELDS) {
    const el = $(id);
    if (el) el.value = "";
  }
}

function refreshPanels() {
  const has = session && !session._closed;
  const ready = Boolean(has && session.ready);
  show("panel-choose", !has);
  show("panel-keys", Boolean(has));
  show("panel-accept", Boolean(has && session.role === "initiator" && !ready));
  show("panel-crypto", ready);
  $("role-label").textContent = has
    ? session.role === "initiator"
      ? "開始側"
      : "応答側"
    : "—";
  $("ready-label").textContent = ready ? "共有鍵が確立しました（このタブのメモリのみ）" : "未確立";
  if (has && session.publicKey) {
    $("my-public").value = session.publicKeyText;
  } else {
    $("my-public").value = "";
  }
}

function busy(on, label) {
  $("busy").hidden = !on;
  if (label) $("busy-text").textContent = label;
  document.querySelectorAll("button").forEach((b) => {
    b.disabled = on;
  });
}

function yieldUi() {
  return new Promise((resolve) => setTimeout(resolve, 30));
}

function describe(err) {
  if (
    err instanceof HandshakeError ||
    err instanceof ProtocolError ||
    err instanceof SessionError ||
    err instanceof DecryptError
  ) {
    return err.message;
  }
  return String(err && err.message ? err.message : err);
}

function closeSession() {
  if (session) session.close();
  session = null;
  clearSensitiveFields();
  refreshPanels();
  setStatus("セッションを破棄しました。鍵と平文はこのタブから消しています。");
}

async function startInitiator() {
  busy(true, "開始側の鍵を生成しています（この端末のみ）…");
  await yieldUi();
  try {
    closeSession();
    session = await MemorySession.initiator();
    refreshPanels();
    setStatus("公開鍵を相手へ渡してください。秘密鍵はこのタブから出ません。", "ok");
  } catch (err) {
    setStatus(describe(err), "err");
  } finally {
    busy(false);
  }
}

async function startResponder() {
  const blob = $("initiator-public").value;
  busy(true, "応答側の鍵を生成し、共有鍵を計算しています…");
  await yieldUi();
  try {
    if (session) session.close();
    session = await MemorySession.responder(decodeBlob(blob));
    $("initiator-public").value = "";
    refreshPanels();
    setStatus("公開鍵を開始側へ返してください。共有鍵はこのタブのメモリにあります。", "ok");
  } catch (err) {
    setStatus(describe(err), "err");
  } finally {
    busy(false);
  }
}

async function acceptPeer() {
  busy(true, "共有鍵を計算しています…");
  await yieldUi();
  try {
    await session.acceptPeer(decodeBlob($("peer-public").value));
    $("peer-public").value = "";
    refreshPanels();
    setStatus("共有鍵を確立しました。平文はサーバに送られません。", "ok");
  } catch (err) {
    setStatus(describe(err), "err");
  } finally {
    busy(false);
  }
}

async function doEncrypt() {
  try {
    const ct = await session.encrypt(utf8Encode($("plaintext").value));
    $("ciphertext").value = bytesToHex(ct);
    setStatus("暗号文を生成しました。この hex だけを相手へ渡してください。", "ok");
  } catch (err) {
    setStatus(describe(err), "err");
  }
}

async function doDecrypt() {
  try {
    const pt = await session.decrypt(hexToBytes($("ciphertext-in").value));
    $("decrypted").value = utf8Decode(pt);
    setStatus("復号しました。平文はこのタブ内だけにあります。", "ok");
  } catch (err) {
    setStatus(describe(err), "err");
  }
}

async function copyText(id) {
  const text = $(id).value;
  await navigator.clipboard.writeText(text);
  setStatus("コピーしました。クリップボード履歴が残る環境では注意してください。", "ok");
}

window.addEventListener("DOMContentLoaded", () => {
  $("btn-initiator").addEventListener("click", startInitiator);
  $("btn-responder").addEventListener("click", startResponder);
  $("btn-accept").addEventListener("click", acceptPeer);
  $("btn-encrypt").addEventListener("click", doEncrypt);
  $("btn-decrypt").addEventListener("click", doDecrypt);
  $("btn-close").addEventListener("click", closeSession);
  $("copy-my-public").addEventListener("click", () => copyText("my-public"));
  $("copy-ciphertext").addEventListener("click", () => copyText("ciphertext"));
  clearSensitiveFields();
  refreshPanels();
  setStatus("計算はこのブラウザ内だけで行います。GitHub Pages はファイル配布のみです。");
});

window.addEventListener("pagehide", () => {
  if (session) session.close();
  clearSensitiveFields();
});

window.addEventListener("error", (ev) => {
  if (ev.error instanceof HandshakeError || ev.error instanceof SessionError) {
    setStatus(ev.error.message, "err");
  }
});
