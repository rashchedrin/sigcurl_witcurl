// Proof of work for a witness request (src/pow.ts): find a nonce such that
// sha256(prefix + nonce) starts with `bits` zero bits. WebCrypto's digest is
// asynchronous and slow for millions of tiny hashes, so this is a plain
// SHA-256 (FIPS 180-4) that only ever hashes this one short message.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const W = new Uint32Array(64);

function block(H, m, off) {
  for (let i = 0; i < 16; i++) W[i] = (m[off + 4 * i] << 24) | (m[off + 4 * i + 1] << 16) | (m[off + 4 * i + 2] << 8) | m[off + 4 * i + 3];
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15], b = W[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let [a, b, c, d, e, f, g, h] = H;
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

// the hash's first word, enough to count up to 32 leading zero bits
export function firstWord(msg) {
  const len = msg.length;
  const n = Math.ceil((len + 9) / 64) * 64;
  const m = new Uint8Array(n);
  m.set(msg);
  m[len] = 0x80;
  const bits = len * 8;
  m[n - 4] = bits >>> 24; m[n - 3] = bits >>> 16; m[n - 2] = bits >>> 8; m[n - 1] = bits;
  m[n - 5] = Math.floor(bits / 2 ** 32);
  const H = new Uint32Array(IV);
  for (let off = 0; off < n; off += 64) block(H, m, off);
  return H;
}

function zeroBits(H) {
  let n = 0;
  for (const w of H) {
    if (w === 0) {
      n += 32;
      continue;
    }
    return n + Math.clz32(w);
  }
  return n;
}

const enc = new TextEncoder();

// prefix: witnessPrefix(node, tier, urlHash, minute); answers the nonce.
// The prefix's full blocks are hashed once (the midstate); each try hashes
// only the tail that holds the nonce.
export function solve(prefix, bits) {
  const pre = enc.encode(prefix);
  const full = Math.floor(pre.length / 64) * 64;
  const mid = new Uint32Array(IV);
  for (let off = 0; off < full; off += 64) block(mid, pre, off);
  const rest = pre.subarray(full);
  const tail = new Uint8Array(192);
  const H = new Uint32Array(8);
  for (let i = 0; ; i++) {
    const nonce = i.toString(16);
    const len = rest.length + nonce.length;
    const n = Math.ceil((len + 9) / 64) * 64;
    tail.fill(0, 0, n);
    tail.set(rest);
    for (let j = 0; j < nonce.length; j++) tail[rest.length + j] = nonce.charCodeAt(j);
    tail[len] = 0x80;
    const total = (pre.length + nonce.length) * 8;
    tail[n - 4] = total >>> 24; tail[n - 3] = total >>> 16; tail[n - 2] = total >>> 8; tail[n - 1] = total;
    H.set(mid);
    for (let off = 0; off < n; off += 64) block(H, tail, off);
    if (zeroBits(H) >= bits) return nonce;
  }
}

if (typeof self !== "undefined" && typeof window === "undefined") {
  self.onmessage = (e) => {
    const { prefix, bits } = e.data;
    self.postMessage({ nonce: solve(prefix, bits) });
  };
}
