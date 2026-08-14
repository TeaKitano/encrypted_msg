/** Line-oriented JSON bridge to docs/js/dxl.js, driven by test_interop.py.
 *
 * One session per process, held in memory, mirroring the ops of the Python
 * stdio driver in src/dxl_p2p/__main__.py.
 */

import { webcrypto } from "node:crypto";
import readline from "node:readline";
import path from "path";
import { pathToFileURL, fileURLToPath } from "url";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const m = await import(pathToFileURL(path.join(root, "docs/js/dxl.js")).href);

let sess = null;

async function handle(req) {
  switch (req.op) {
    case "expand": {
      const poly = await m.expandPublicParam(m.hexToBytes(req.seed));
      return { coeffs: poly.coeffs.map(String) };
    }
    case "initiator":
      sess = await m.MemorySession.initiator();
      return { public_key: sess.publicKeyText };
    case "responder":
      sess = await m.MemorySession.responder(m.decodeBlob(req.peer));
      return { public_key: sess.publicKeyText };
    case "accept":
      await sess.acceptPeer(m.decodeBlob(req.peer));
      return { ready: sess.ready };
    case "encrypt":
      return { ciphertext: m.bytesToHex(await sess.encrypt(m.utf8Encode(req.text))) };
    case "decrypt":
      return { text: m.utf8Decode(await sess.decrypt(m.hexToBytes(req.ciphertext))) };
    default:
      return { error: `unknown op: ${req.op}` };
  }
}

const rl = readline.createInterface({ input: process.stdin });
for await (const line of rl) {
  if (!line.trim()) continue;
  let out;
  try {
    out = await handle(JSON.parse(line));
  } catch (err) {
    out = { error: `${err.constructor.name}: ${err.message}` };
  }
  process.stdout.write(`${JSON.stringify(out)}\n`);
}
