import { webcrypto } from "node:crypto";
import { pathToFileURL } from "url";
import path from "path";
import { fileURLToPath } from "url";

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const mod = await import(pathToFileURL(path.join(root, "docs/js/dxl.js")).href);

const {
  HEADER_LEN,
  MemorySession,
  PARAMS,
  Poly,
  ProtocolError,
  SEED_BYTES,
  centered,
  checkPeerPoly,
  decodeBlob,
  expandPublicParam,
  extractBit,
  packInitiatorPublic,
  packResponderPublic,
  utf8Decode,
  utf8Encode,
} = mod;

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

async function assertThrows(fn, type, msg) {
  try {
    await fn();
  } catch (err) {
    assert(err instanceof type, `${msg}: got ${err.constructor.name} (${err.message})`);
    return;
  }
  throw new Error(`${msg}: nothing was thrown`);
}

function testExtractor() {
  const q = 17n;
  const delta = 2n;
  for (let y = 0n; y < q; y++) {
    for (const b of [0, 1]) {
      const t = q / 4n;
      const c = centered(y, q);
      const sigma = b === 0
        ? c >= -t && c <= t ? 0 : 1
        : c >= -t + 1n && c <= t + 1n ? 0 : 1;
      for (let eps = -1n; eps <= 1n; eps++) {
        const x = ((y + 2n * eps) % q + q) % q;
        const diff = centered(x - y, q);
        const ad = diff < 0n ? -diff : diff;
        if (ad > delta) continue;
        assert(
          extractBit(x, sigma, q) === extractBit(y, sigma, q),
          `extractor mismatch x=${x} y=${y} b=${b}`,
        );
      }
    }
  }
}

/** The seed expansion has to match the Python implementation byte for byte. */
async function testSeedExpansionVector() {
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed[i] = i;
  const m = await expandPublicParam(seed);
  const head = m.coeffs.slice(0, 8).map(String).join(",");
  const expected = "1228684,380264,372359,535105,1742683,1235602,1056772,795547";
  assert(head === expected, `seed expansion drifted from Python: ${head}`);

  const other = await expandPublicParam(new Uint8Array(32));
  assert(other.coeffs[0] !== m.coeffs[0], "different seeds gave the same m");
}

async function testHandshake() {
  const alice = await MemorySession.initiator();
  const bob = await MemorySession.responder(alice.publicKey);
  await alice.acceptPeer(bob.publicKey);
  assert(alice.ready && bob.ready, "not ready");

  const msg = utf8Encode("github-pages-local");
  const ct = await alice.encrypt(msg);
  assert(utf8Decode(await bob.decrypt(ct)) === "github-pages-local", "roundtrip failed");
  const back = await bob.encrypt(utf8Encode("ack"));
  assert(utf8Decode(await alice.decrypt(back)) === "ack", "reverse roundtrip failed");

  const polyBytes = PARAMS.n * PARAMS.coeffByteLen;
  assert(
    alice.publicKey.length === HEADER_LEN + SEED_BYTES + polyBytes,
    `alice pub ${alice.publicKey.length}`,
  );
  assert(
    bob.publicKey.length === HEADER_LEN + polyBytes + PARAMS.n / 8,
    `bob pub ${bob.publicKey.length}`,
  );
  assert(alice._sharedKey.length === 32, "session key is not 32 bytes");

  const text = alice.publicKeyText;
  const spaced = `${text.slice(0, 40)}\n  ${text.slice(40)}`;
  assert(decodeBlob(spaced).length === alice.publicKey.length, "whitespace broke decoding");

  alice.close();
  bob.close();
}

/** The blob that used to force both peers to an all-zero session key. */
async function testAllZeroHandshakeRefused() {
  const zeros = new Uint8Array(PARAMS.n * PARAMS.coeffByteLen);
  await assertThrows(
    () => MemorySession.responder(packInitiatorPublic(new Uint8Array(SEED_BYTES), zeros)),
    ProtocolError,
    "zero pA was accepted",
  );

  const alice = await MemorySession.initiator();
  const evil = packResponderPublic(
    new Uint8Array([...zeros, ...new Uint8Array(PARAMS.n / 8)]),
  );
  await assertThrows(() => alice.acceptPeer(evil), ProtocolError, "zero pB was accepted");
  alice.close();

  checkPeerPoly(await expandPublicParam(new Uint8Array(SEED_BYTES)));
}

function testBadBlobs() {
  for (const bad of ["", "   ", "これは公開鍵ではありません", "zz=="]) {
    let threw = false;
    try {
      decodeBlob(bad);
    } catch {
      threw = true;
    }
    assert(threw, `decodeBlob accepted ${JSON.stringify(bad)}`);
  }
}

testExtractor();
await testSeedExpansionVector();
await testHandshake();
await testAllZeroHandshakeRefused();
testBadBlobs();
console.log("js dxl tests ok", PARAMS.name);
