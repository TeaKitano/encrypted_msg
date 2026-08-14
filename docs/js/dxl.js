/** DXL-1024 RLWE (ePrint 2012/688) + handshake blobs. Browser / Node, no I/O.
 *
 * Byte-for-byte compatible with the Python package in ../../src: same seed
 * expansion, same transcript, same HKDF, same blob layout.
 *
 * n = 1024, q = 2101249, sigma = 8 puts primal uSVP at roughly 184 bits
 * classical. The earlier n = 256 / q = 2^32 set from the paper's asymptotic
 * formula was worth about 17 bits and is gone.
 */

export const PARAMS = Object.freeze({
  n: 1024,
  q: 2101249n,
  sigma: 8,
  coeffByteLen: 3,
  coeffBitLen: 22,
  name: "DXL-1024",
});

export const MAGIC = new Uint8Array([0x44, 0x58, 0x4c, 0x50]); // DXLP
export const VERSION = 2;
export const ROLE_INITIATOR = 1;
export const ROLE_RESPONDER = 2;
export const HEADER_LEN = 6;
export const SEED_BYTES = 32;

const TEXT = new TextEncoder();
const PUBLIC_PARAM_LABEL = TEXT.encode("DXL-P2P v2 public param m");
const TRANSCRIPT_LABEL = TEXT.encode("DXL-P2P v2 transcript");
const KDF_SALT = TEXT.encode("DXL-P2P v2 session key");
const SESSION_KEY_BYTES = 32;

export class HandshakeError extends Error {}
export class SessionError extends Error {}
export class DecryptError extends Error {}
export class ProtocolError extends Error {}

function modQ(x, q) {
  let r = x % q;
  if (r < 0n) r += q;
  return r;
}

export function centered(x, q) {
  let r = modQ(x, q);
  const half = (q - 1n) / 2n;
  if (r > half) r -= q;
  return r;
}

function randBelowNumber(n) {
  const max = 0x100000000;
  const limit = max - (max % n);
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

function randBits(k) {
  const bytes = Math.ceil(k / 8);
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let x = 0n;
  for (const b of buf) x = (x << 8n) | BigInt(b);
  return x & ((1n << BigInt(k)) - 1n);
}

export function sampleDiscreteGaussian(sigma, tail = 12) {
  const bound = Math.max(1, Math.ceil(tail * sigma));
  const span = 2 * bound + 1;
  const denom = sigma * sigma;
  while (true) {
    const x = randBelowNumber(span) - bound;
    const accept = Math.exp((-Math.PI * x * x) / denom);
    const u = Number(randBits(53)) / 2 ** 53;
    if (u < accept) return x;
  }
}

export class Poly {
  constructor(coeffs, q) {
    this.q = q;
    this.coeffs = coeffs.map((c) => modQ(BigInt(c), q));
  }

  get n() {
    return this.coeffs.length;
  }

  add(other) {
    return new Poly(
      this.coeffs.map((a, i) => a + other.coeffs[i]),
      this.q,
    );
  }

  timesConst(k) {
    const kk = BigInt(k);
    return new Poly(
      this.coeffs.map((c) => c * kk),
      this.q,
    );
  }

  /** Negacyclic convolution modulo (x^n + 1, q).
   *
   * Done in doubles rather than BigInt: coefficients are below 2^22, so a
   * product is below 2^44 and reducing it mod q before accumulating keeps
   * every partial sum under n * q < 2^32, well inside the exact integer
   * range of a double. Same results as the BigInt version, far faster.
   */
  mul(other) {
    const n = this.n;
    const q = Number(this.q);
    const a = new Float64Array(n);
    const b = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      a[i] = Number(this.coeffs[i]);
      b[i] = Number(other.coeffs[i]);
    }
    const out = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      const ai = a[i];
      if (ai === 0) continue;
      for (let j = 0; j < n; j++) {
        const prod = (ai * b[j]) % q;
        const k = i + j;
        if (k < n) out[k] += prod;
        else out[k - n] -= prod;
      }
    }
    const coeffs = new Array(n);
    for (let i = 0; i < n; i++) {
      let c = out[i] % q;
      if (c < 0) c += q;
      coeffs[i] = BigInt(c);
    }
    return new Poly(coeffs, this.q);
  }

  toBytes(width) {
    const out = new Uint8Array(this.n * width);
    for (let i = 0; i < this.n; i++) {
      let x = this.coeffs[i];
      const base = i * width;
      for (let j = 0; j < width; j++) {
        out[base + j] = Number(x & 0xffn);
        x >>= 8n;
      }
    }
    return out;
  }

  static fromBytes(data, n, q, width) {
    if (data.length !== n * width) {
      throw new HandshakeError(`expected ${n * width} bytes, got ${data.length}`);
    }
    const coeffs = [];
    for (let i = 0; i < n; i++) {
      let x = 0n;
      for (let j = width - 1; j >= 0; j--) {
        x = (x << 8n) | BigInt(data[i * width + j]);
      }
      if (x >= q) throw new HandshakeError("coefficient out of range for q");
      coeffs.push(x);
    }
    return new Poly(coeffs, q);
  }
}

/** Expand the public ring element m from a 32-byte seed.
 *
 * Neither peer gets to choose m, only the seed. A chosen m = 0 would drive
 * every derived bit to a constant, so this removes that whole class of
 * degenerate handshakes.
 *
 * The stream is HMAC-SHA256 in counter mode because Web Crypto has no
 * SHAKE: block(i) = HMAC(seed, LABEL || uint32_be(i)), concatenated.
 */
export async function expandPublicParam(seed, params = PARAMS) {
  if (seed.length !== SEED_BYTES) {
    throw new HandshakeError(`seed must be ${SEED_BYTES} bytes`);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    seed,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const width = (params.coeffBitLen + 7) >> 3;
  const mask = (1n << BigInt(params.coeffBitLen)) - 1n;
  const coeffs = [];
  let buf = new Uint8Array(0);
  let off = 0;
  let counter = 0;
  while (coeffs.length < params.n) {
    if (off + width > buf.length) {
      const msg = new Uint8Array(PUBLIC_PARAM_LABEL.length + 4);
      msg.set(PUBLIC_PARAM_LABEL, 0);
      new DataView(msg.buffer).setUint32(PUBLIC_PARAM_LABEL.length, counter, false);
      counter += 1;
      const block = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
      const rest = buf.subarray(off);
      const merged = new Uint8Array(rest.length + block.length);
      merged.set(rest, 0);
      merged.set(block, rest.length);
      buf = merged;
      off = 0;
    }
    let value = 0n;
    for (let j = 0; j < width; j++) value |= BigInt(buf[off + j]) << BigInt(8 * j);
    off += width;
    value &= mask;
    if (value < params.q) coeffs.push(value);
  }
  return new Poly(coeffs, params.q);
}

/** HKDF-SHA256 over the raw reconciliation bits, bound to the transcript.
 *
 * The transcript is hashed to 32 bytes first: it runs to several kilobytes
 * and some HKDF implementations cap `info` at 1 KiB.
 */
async function deriveSessionKey(rawBits, transcript) {
  const info = new Uint8Array(await crypto.subtle.digest("SHA-256", transcript));
  const ikm = await crypto.subtle.importKey("raw", rawBits, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: KDF_SALT, info },
    ikm,
    SESSION_KEY_BYTES * 8,
  );
  return new Uint8Array(bits);
}

function plusTwice(left, err) {
  return left.add(err.timesConst(2));
}

function errorPoly(params) {
  const coeffs = [];
  for (let i = 0; i < params.n; i++) {
    coeffs.push(sampleDiscreteGaussian(params.sigma));
  }
  return new Poly(coeffs, params.q);
}

/** Refuse peer polynomials that are implausibly close to zero.
 *
 * An honest pA or pB is masked by m * s and looks uniform, so roughly a
 * quarter of its centered coefficients land within +-q/8. An all-zero blob
 * would collapse the derived key to a constant. A sanity check, not
 * authentication.
 */
export function checkPeerPoly(poly, params = PARAMS) {
  const threshold = params.q / 8n;
  let small = 0;
  for (const c of poly.coeffs) {
    const cc = centered(c, params.q);
    if ((cc < 0n ? -cc : cc) <= threshold) small += 1;
  }
  if (small > poly.n / 2) {
    throw new ProtocolError(
      "peer polynomial is implausibly small; refusing to derive a key from it",
    );
  }
}

function sigma0(x, q) {
  const t = q / 4n;
  const c = centered(x, q);
  return c >= -t && c <= t ? 0 : 1;
}

function sigma1(x, q) {
  const t = q / 4n;
  const c = centered(x, q);
  return c >= -t + 1n && c <= t + 1n ? 0 : 1;
}

function signalBit(x, q, b) {
  return b === 0 ? sigma0(x, q) : sigma1(x, q);
}

export function extractBit(x, sigma, q) {
  const shifted = x + BigInt(sigma) * ((q - 1n) / 2n);
  return Number(centered(shifted, q) & 1n);
}

function generateSignal(poly) {
  const b = Number(randBits(1));
  return poly.coeffs.map((c) => signalBit(c, poly.q, b));
}

function extractKeyBits(poly, signal) {
  return poly.coeffs.map((c, i) => extractBit(c, signal[i], poly.q));
}

function bitsToBytes(bits) {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) out[i >> 3] |= 1 << (i & 7);
  }
  return out;
}

function unpackSignal(data, n) {
  const bits = [];
  for (let i = 0; i < n; i++) {
    bits.push((data[i >> 3] >> (i & 7)) & 1);
  }
  return bits;
}

function polySize(params) {
  return params.n * params.coeffByteLen;
}

function signalSize(params) {
  return (params.n + 7) >> 3;
}

function header(role) {
  return new Uint8Array([...MAGIC, VERSION, role]);
}

function concatBytes(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function transcriptOf(seed, pA, pB, signal) {
  return concatBytes(TRANSCRIPT_LABEL, seed, pA, pB, signal);
}

function splitHeader(blob) {
  if (blob.length < HEADER_LEN) throw new HandshakeError("handshake blob is too short");
  if (blob[0] !== MAGIC[0] || blob[1] !== MAGIC[1] || blob[2] !== MAGIC[2] || blob[3] !== MAGIC[3]) {
    throw new HandshakeError("not a DXL-P2P handshake blob");
  }
  if (blob[4] !== VERSION) {
    throw new HandshakeError(
      `unsupported version ${blob[4]}; this build speaks version ${VERSION}`,
    );
  }
  return { role: blob[5], body: blob.subarray(HEADER_LEN) };
}

export function packInitiatorPublic(seed, pA, params = PARAMS) {
  if (seed.length !== SEED_BYTES) throw new HandshakeError(`seed must be ${SEED_BYTES} bytes`);
  if (pA.length !== polySize(params)) {
    throw new HandshakeError("initiator public polynomial has the wrong length");
  }
  return concatBytes(header(ROLE_INITIATOR), seed, pA);
}

export function unpackInitiatorPublic(blob, params = PARAMS) {
  const { role, body } = splitHeader(blob);
  if (role !== ROLE_INITIATOR) throw new HandshakeError("expected an initiator public key");
  const expected = SEED_BYTES + polySize(params);
  if (body.length !== expected) {
    throw new HandshakeError(`initiator public key must be ${HEADER_LEN + expected} bytes`);
  }
  return { seed: body.subarray(0, SEED_BYTES), pA: body.subarray(SEED_BYTES) };
}

export function packResponderPublic(pBAndSignal, params = PARAMS) {
  const expected = polySize(params) + signalSize(params);
  if (pBAndSignal.length !== expected) {
    throw new HandshakeError("responder public key has the wrong length");
  }
  return concatBytes(header(ROLE_RESPONDER), pBAndSignal);
}

export function unpackResponderPublic(blob, params = PARAMS) {
  const { role, body } = splitHeader(blob);
  if (role !== ROLE_RESPONDER) throw new HandshakeError("expected a responder public key");
  const expected = polySize(params) + signalSize(params);
  if (body.length !== expected) {
    throw new HandshakeError(`responder public key must be ${HEADER_LEN + expected} bytes`);
  }
  return body;
}

function wipe(buf) {
  if (!buf) return;
  crypto.getRandomValues(buf);
  buf.fill(0);
}

async function importAesKey(raw) {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export class MemorySession {
  constructor() {
    this.role = null;
    this.publicKey = null;
    this._params = PARAMS;
    this._seed = null;
    this._sA = null;
    this._pABytes = null;
    this._sharedKey = null;
    this._closed = false;
  }

  get ready() {
    return !this._closed && this._sharedKey !== null;
  }

  get publicKeyText() {
    return bytesToBase64(this.publicKey);
  }

  static async initiator(params = PARAMS) {
    const seed = crypto.getRandomValues(new Uint8Array(SEED_BYTES));
    const m = await expandPublicParam(seed, params);
    const sA = errorPoly(params);
    const eA = errorPoly(params);
    const pA = plusTwice(m.mul(sA), eA);
    const sess = new MemorySession();
    sess.role = "initiator";
    sess._params = params;
    sess._seed = seed;
    sess._sA = sA;
    sess._pABytes = pA.toBytes(params.coeffByteLen);
    sess.publicKey = packInitiatorPublic(seed, sess._pABytes, params);
    return sess;
  }

  static async responder(initiatorPublicKey, params = PARAMS) {
    const { seed, pA } = unpackInitiatorPublic(initiatorPublicKey, params);
    const m = await expandPublicParam(seed, params);
    const pAPoly = Poly.fromBytes(pA, params.n, params.q, params.coeffByteLen);
    checkPeerPoly(pAPoly, params);
    const sB = errorPoly(params);
    const eB = errorPoly(params);
    const ePrimeB = errorPoly(params);
    const kB = plusTwice(pAPoly.mul(sB), ePrimeB);
    const signal = generateSignal(kB);
    const pB = plusTwice(m.mul(sB), eB);
    const raw = bitsToBytes(extractKeyBits(kB, signal));
    const pBBytes = pB.toBytes(params.coeffByteLen);
    const signalBytes = bitsToBytes(signal);
    const sess = new MemorySession();
    sess.role = "responder";
    sess._params = params;
    sess.publicKey = packResponderPublic(concatBytes(pBBytes, signalBytes), params);
    sess._sharedKey = await deriveSessionKey(
      raw,
      transcriptOf(seed, pA, pBBytes, signalBytes),
    );
    return sess;
  }

  async acceptPeer(responderPublicKey) {
    this._ensureOpen();
    if (this.role !== "initiator" || !this._sA) {
      throw new SessionError("only the initiator can accept a responder public key");
    }
    if (this._sharedKey) throw new SessionError("shared key is already established");
    const params = this._params;
    const respMsg = unpackResponderPublic(responderPublicKey, params);
    const width = polySize(params);
    const pBBytes = respMsg.subarray(0, width);
    const signalBytes = respMsg.subarray(width);
    const pB = Poly.fromBytes(pBBytes, params.n, params.q, params.coeffByteLen);
    checkPeerPoly(pB, params);
    const signal = unpackSignal(signalBytes, params.n);
    const ePrimeA = errorPoly(params);
    const kA = plusTwice(this._sA.mul(pB), ePrimeA);
    const raw = bitsToBytes(extractKeyBits(kA, signal));
    this._sharedKey = await deriveSessionKey(
      raw,
      transcriptOf(this._seed, this._pABytes, pBBytes, signalBytes),
    );
    this._sA = null;
    this._seed = null;
    this._pABytes = null;
  }

  async encrypt(plaintext) {
    this._requireKey();
    const key = await importAesKey(this._sharedKey);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const body = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext),
    );
    return concatBytes(nonce, body);
  }

  async decrypt(blob) {
    this._requireKey();
    if (blob.length < 12 + 16) throw new DecryptError("ciphertext is too short");
    const nonce = blob.subarray(0, 12);
    const body = blob.subarray(12);
    const key = await importAesKey(this._sharedKey);
    try {
      return new Uint8Array(
        await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, body),
      );
    } catch (err) {
      throw new DecryptError("authentication failed");
    }
  }

  close() {
    if (this._closed) return;
    wipe(this._sharedKey);
    this._sharedKey = null;
    this._sA = null;
    this._seed = null;
    this._pABytes = null;
    this.publicKey = null;
    this.role = null;
    this._closed = true;
  }

  _ensureOpen() {
    if (this._closed) throw new SessionError("session is closed");
  }

  _requireKey() {
    this._ensureOpen();
    if (!this._sharedKey) throw new SessionError("shared key is not established yet");
  }
}

export function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x2000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x2000));
  }
  return btoa(s);
}

function tryBase64(text) {
  try {
    const binary = atob(text);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch (err) {
    return null;
  }
}

function tryHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(text)) return null;
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Parse a pasted blob, tolerating whitespace and the older hex encoding.
 *
 * Hex digits are also valid base64 characters, so the encoding cannot be
 * guessed from the alphabet alone. The magic prefix decides instead.
 */
export function decodeBlob(text) {
  const clean = text.replace(/\s+/g, "");
  if (!clean) throw new HandshakeError("no handshake blob was provided");
  for (const decoded of [tryBase64(clean), tryHex(clean)]) {
    if (
      decoded &&
      decoded.length >= 4 &&
      decoded[0] === MAGIC[0] &&
      decoded[1] === MAGIC[1] &&
      decoded[2] === MAGIC[2] &&
      decoded[3] === MAGIC[3]
    ) {
      return decoded;
    }
  }
  throw new HandshakeError("this does not look like a DXL-P2P handshake blob");
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, "").replace(/^0x/i, "");
  if (clean.length % 2 !== 0) throw new HandshakeError("hex length must be even");
  if (!/^[0-9a-f]*$/i.test(clean)) throw new HandshakeError("invalid hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes) {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}
