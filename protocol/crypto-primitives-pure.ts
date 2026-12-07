// SPDX-License-Identifier: MIT OR Apache-2.0
// Pure-TypeScript cryptographic primitives separated from the policy/registry engine
// so production deployments can swap in audited constant-time libraries or WASM backends.
//
// Security note:
// - Camellia-256 uses table-driven S-Boxes (PoC-grade; susceptible to cache-timing side channels).
// - JavaScript BigInt arithmetic in Keccak/Poly1305/GHASH is not guaranteed constant-time.
// - Prefer WebCrypto AES-256-GCM / SHA-2 or audited constant-time native/WASM backends in production.

// ============================================================================
// 1. Pure-TS FIPS 202 Keccak-f[1600], SHA3-256, SHAKE256, KMAC256, HKDF-SHA3-256
// ============================================================================

const KECCAK_RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC: readonly bigint[] = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n,
  27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n, 39n, 61n, 20n, 44n,
];

const KECCAK_PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK64 = 0xffffffffffffffffn;

function rotl64(x: bigint, s: bigint): bigint {
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(st: BigUint64Array): void {
  const bc = new BigUint64Array(5);
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1n);
      for (let j = 0; j < 25; j += 5) {
        st[j + i] ^= t;
      }
    }
    // Rho and Pi
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    // Iota
    st[0] ^= KECCAK_RC[round];
  }
}

function keccakSponge(
  input: Uint8Array,
  rateBytes: number,
  domainSep: number,
  outputLen: number,
): Uint8Array {
  const stateBytes = new Uint8Array(200);
  const stateLanes = new BigUint64Array(stateBytes.buffer);
  let pos = 0;
  for (let i = 0; i < input.length; i++) {
    stateBytes[pos++] ^= input[i];
    if (pos === rateBytes) {
      keccakF1600(stateLanes);
      pos = 0;
    }
  }
  // Pad10*1 with domain separation
  stateBytes[pos] ^= domainSep;
  stateBytes[rateBytes - 1] ^= 0x80;
  keccakF1600(stateLanes);

  const out = new Uint8Array(outputLen);
  let outPos = 0;
  while (outPos < outputLen) {
    const take = Math.min(rateBytes, outputLen - outPos);
    out.set(stateBytes.subarray(0, take), outPos);
    outPos += take;
    if (outPos < outputLen) {
      keccakF1600(stateLanes);
    }
  }
  return out;
}

export function sha3_256(input: Uint8Array): Uint8Array {
  return keccakSponge(input, 136, 0x06, 32);
}

export function shake256(input: Uint8Array, outputLen: number): Uint8Array {
  return keccakSponge(input, 136, 0x1f, outputLen);
}

function encodeIntBytes(x: number): Uint8Array {
  if (x === 0) return new Uint8Array([0]);
  const bytes: number[] = [];
  let v = x;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return new Uint8Array(bytes);
}

function leftEncode(x: number): Uint8Array {
  const b = encodeIntBytes(x);
  const out = new Uint8Array(1 + b.length);
  out[0] = b.length;
  out.set(b, 1);
  return out;
}

function rightEncode(x: number): Uint8Array {
  const b = encodeIntBytes(x);
  const out = new Uint8Array(b.length + 1);
  out.set(b, 0);
  out[b.length] = b.length;
  return out;
}

function encodeString(s: Uint8Array): Uint8Array {
  const lenEnc = leftEncode(s.length * 8);
  const out = new Uint8Array(lenEnc.length + s.length);
  out.set(lenEnc, 0);
  out.set(s, lenEnc.length);
  return out;
}

function bytepad(parts: Uint8Array[], w: number): Uint8Array {
  const wEnc = leftEncode(w);
  let total = wEnc.length;
  for (const p of parts) total += p.length;
  const paddedLen = Math.ceil(total / w) * w;
  const out = new Uint8Array(paddedLen);
  let off = 0;
  out.set(wEnc, off);
  off += wEnc.length;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** NIST SP 800-185 cSHAKE256 (used by KMAC256). */
export function cshake256(
  input: Uint8Array,
  outputLen: number,
  functionName: Uint8Array,
  customization: Uint8Array,
): Uint8Array {
  if (functionName.length === 0 && customization.length === 0) {
    return shake256(input, outputLen);
  }
  const prefix = bytepad([encodeString(functionName), encodeString(customization)], 136);
  const combined = new Uint8Array(prefix.length + input.length);
  combined.set(prefix, 0);
  combined.set(input, prefix.length);
  return keccakSponge(combined, 136, 0x04, outputLen);
}

/** NIST SP 800-185 KMAC256(K, X, L, S). */
export function kmac256(
  key: Uint8Array,
  data: Uint8Array,
  outputLen: number,
  customization: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const keyBlock = bytepad([encodeString(key)], 136);
  const rightLen = rightEncode(outputLen * 8);
  const x = new Uint8Array(keyBlock.length + data.length + rightLen.length);
  x.set(keyBlock, 0);
  x.set(data, keyBlock.length);
  x.set(rightLen, keyBlock.length + data.length);
  return cshake256(x, outputLen, new TextEncoder().encode('KMAC'), customization);
}

// HMAC-SHA3-256 and RFC 5869 HKDF-SHA3-256
export function hmacSha3_256(key: Uint8Array, data: Uint8Array): Uint8Array {
  const blockSize = 136; // SHA3-256 rate in bytes
  const k = key.length > blockSize ? sha3_256(key) : key;
  const ipad = new Uint8Array(blockSize + data.length);
  const opad = new Uint8Array(blockSize + 32);
  ipad.fill(0x36, 0, blockSize);
  opad.fill(0x5c, 0, blockSize);
  for (let i = 0; i < k.length; i++) {
    ipad[i] ^= k[i];
    opad[i] ^= k[i];
  }
  ipad.set(data, blockSize);
  const inner = sha3_256(ipad);
  opad.set(inner, blockSize);
  return sha3_256(opad);
}

export function hkdfSha3_256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const actualSalt = salt.length > 0 ? salt : new Uint8Array(32);
  const prk = hmacSha3_256(actualSalt, ikm);
  const n = Math.ceil(length / 32);
  if (n > 255) throw new Error('HKDF-SHA3-256 output length too large');
  const okm = new Uint8Array(n * 32);
  let prev: Uint8Array = new Uint8Array(0);
  for (let i = 1; i <= n; i++) {
    const input = new Uint8Array(prev.length + info.length + 1);
    input.set(prev, 0);
    input.set(info, prev.length);
    input[prev.length + info.length] = i;
    prev = hmacSha3_256(prk, input);
    okm.set(prev, (i - 1) * 32);
  }
  return okm.subarray(0, length);
}

// ============================================================================
// 2. Pure-TS Camellia-256 (RFC 3713) + NIST SP 800-38D GCM
// ============================================================================

const CAMELLIA_SBOX1 = new Uint8Array([
  112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
  35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
  134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
  166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
  139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
  223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
  20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
  254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
  170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
  16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
  135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
  82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
  233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
  120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
  114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
  64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
]);

const CAMELLIA_SBOX2 = new Uint8Array(256);
const CAMELLIA_SBOX3 = new Uint8Array(256);
const CAMELLIA_SBOX4 = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  const s1 = CAMELLIA_SBOX1[i];
  CAMELLIA_SBOX2[i] = ((s1 << 1) | (s1 >>> 7)) & 0xff;
  CAMELLIA_SBOX3[i] = ((s1 >>> 1) | (s1 << 7)) & 0xff;
  const rot = ((i << 1) | (i >>> 7)) & 0xff;
  CAMELLIA_SBOX4[i] = CAMELLIA_SBOX1[rot];
}

const CAMELLIA_SIGMA: readonly bigint[] = [
  0xa09e667f3bcc908bn,
  0xb67ae8584caa73b2n,
  0xc6ef372fe94f82ben,
  0x54ff53a5f1d36f1cn,
  0x10e527fade682d1dn,
  0xb05688c2b3e6c1fdn,
];

function camelliaF(x: bigint, k: bigint): bigint {
  const v = x ^ k;
  const t1 = CAMELLIA_SBOX1[Number((v >> 56n) & 0xffn)];
  const t2 = CAMELLIA_SBOX2[Number((v >> 48n) & 0xffn)];
  const t3 = CAMELLIA_SBOX3[Number((v >> 40n) & 0xffn)];
  const t4 = CAMELLIA_SBOX4[Number((v >> 32n) & 0xffn)];
  const t5 = CAMELLIA_SBOX2[Number((v >> 24n) & 0xffn)];
  const t6 = CAMELLIA_SBOX3[Number((v >> 16n) & 0xffn)];
  const t7 = CAMELLIA_SBOX4[Number((v >> 8n) & 0xffn)];
  const t8 = CAMELLIA_SBOX1[Number(v & 0xffn)];

  const y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
  const y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
  const y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
  const y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
  const y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
  const y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
  const y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
  const y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;

  return (
    (BigInt(y1) << 56n)
    | (BigInt(y2) << 48n)
    | (BigInt(y3) << 40n)
    | (BigInt(y4) << 32n)
    | (BigInt(y5) << 24n)
    | (BigInt(y6) << 16n)
    | (BigInt(y7) << 8n)
    | BigInt(y8)
  );
}

function camelliaFL(x: bigint, kl: bigint): bigint {
  const xl = Number((x >> 32n) & 0xffffffffn) >>> 0;
  const xr = Number(x & 0xffffffffn) >>> 0;
  const kll = Number((kl >> 32n) & 0xffffffffn) >>> 0;
  const klr = Number(kl & 0xffffffffn) >>> 0;
  const t1 = (xl & kll) >>> 0;
  const yr = (xr ^ (((t1 << 1) | (t1 >>> 31)) >>> 0)) >>> 0;
  const yl = (xl ^ (yr | klr)) >>> 0;
  return (BigInt(yl) << 32n) | BigInt(yr);
}

function camelliaFLInv(y: bigint, kl: bigint): bigint {
  const yl = Number((y >> 32n) & 0xffffffffn) >>> 0;
  const yr = Number(y & 0xffffffffn) >>> 0;
  const kll = Number((kl >> 32n) & 0xffffffffn) >>> 0;
  const klr = Number(kl & 0xffffffffn) >>> 0;
  const xl = (yl ^ (yr | klr)) >>> 0;
  const t1 = (xl & kll) >>> 0;
  const xr = (yr ^ (((t1 << 1) | (t1 >>> 31)) >>> 0)) >>> 0;
  return (BigInt(xl) << 32n) | BigInt(xr);
}

function readU64BE(buf: Uint8Array, offset: number): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v = (v << 8n) | BigInt(buf[offset + i]);
  }
  return v;
}

function writeU64BE(buf: Uint8Array, offset: number, val: bigint): void {
  for (let i = 7; i >= 0; i--) {
    buf[offset + i] = Number(val & 0xffn);
    val >>= 8n;
  }
}

function rotl128(hi: bigint, lo: bigint, shift: number): [bigint, bigint] {
  const s = BigInt(shift % 128);
  if (s === 0n) return [hi, lo];
  if (s < 64n) {
    return [
      ((hi << s) | (lo >> (64n - s))) & MASK64,
      ((lo << s) | (hi >> (64n - s))) & MASK64,
    ];
  }
  const s2 = s - 64n;
  return [
    ((lo << s2) | (hi >> (64n - s2))) & MASK64,
    ((hi << s2) | (lo >> (64n - s2))) & MASK64,
  ];
}

interface Camellia256Subkeys {
  kw: [bigint, bigint, bigint, bigint];
  k: bigint[]; // 24 round keys
  ke: [bigint, bigint, bigint, bigint, bigint, bigint];
}

function expandCamellia256Key(key: Uint8Array): Camellia256Subkeys {
  if (key.length !== 32) {
    throw new Error(`Camellia-256 requires a 32-byte key, got ${key.length}`);
  }
  const kll = readU64BE(key, 0);
  const klr = readU64BE(key, 8);
  const krl = readU64BE(key, 16);
  const krr = readU64BE(key, 24);

  let d1 = kll ^ krl;
  let d2 = klr ^ krr;
  d2 ^= camelliaF(d1, CAMELLIA_SIGMA[0]);
  d1 ^= camelliaF(d2, CAMELLIA_SIGMA[1]);
  d1 ^= kll;
  d2 ^= klr;
  d2 ^= camelliaF(d1, CAMELLIA_SIGMA[2]);
  d1 ^= camelliaF(d2, CAMELLIA_SIGMA[3]);
  const kal = d1;
  const kar = d2;

  d1 = kal ^ krl;
  d2 = kar ^ krr;
  d2 ^= camelliaF(d1, CAMELLIA_SIGMA[4]);
  d1 ^= camelliaF(d2, CAMELLIA_SIGMA[5]);
  const kbl = d1;
  const kbr = d2;

  const kl15 = rotl128(kll, klr, 15);
  const kl45 = rotl128(kll, klr, 45);
  const kl60 = rotl128(kll, klr, 60);
  const kl77 = rotl128(kll, klr, 77);
  const kl94 = rotl128(kll, klr, 94);
  const kl111 = rotl128(kll, klr, 111);

  const kr15 = rotl128(krl, krr, 15);
  const kr30 = rotl128(krl, krr, 30);
  const kr60 = rotl128(krl, krr, 60);
  const kr94 = rotl128(krl, krr, 94);

  const ka15 = rotl128(kal, kar, 15);
  const ka45 = rotl128(kal, kar, 45);
  const ka77 = rotl128(kal, kar, 77);
  const ka94 = rotl128(kal, kar, 94);

  const kb30 = rotl128(kbl, kbr, 30);
  const kb60 = rotl128(kbl, kbr, 60);
  const kb111 = rotl128(kbl, kbr, 111);

  const kw: [bigint, bigint, bigint, bigint] = [kll, klr, kb111[0], kb111[1]];
  const ke: [bigint, bigint, bigint, bigint, bigint, bigint] = [
    kr30[0], kr30[1], kl60[0], kl60[1], ka77[0], ka77[1],
  ];
  const k: bigint[] = [
    kbl, kbr,           // k1, k2
    kr15[0], kr15[1],   // k3, k4
    ka15[0], ka15[1],   // k5, k6
    kb30[0], kb30[1],   // k7, k8
    kl45[0], kl45[1],   // k9, k10
    ka45[0], ka45[1],   // k11, k12
    kr60[0], kr60[1],   // k13, k14
    kb60[0], kb60[1],   // k15, k16
    kl77[0], kl77[1],   // k17, k18
    kr94[0], kr94[1],   // k19, k20
    ka94[0], ka94[1],   // k21, k22
    kl111[0], kl111[1], // k23, k24
  ];

  void kl15;
  void kl94;
  return { kw, k, ke };
}

/** RFC 3713 Camellia-256 single 16-byte block encryption (for test vector & GCM use). */
export function camellia256EncryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  return camellia256EncryptBlockWithSubkeys(expandCamellia256Key(key), block);
}

function camellia256EncryptBlockWithSubkeys(sk: Camellia256Subkeys, block: Uint8Array): Uint8Array {
  let d1 = readU64BE(block, 0) ^ sk.kw[0];
  let d2 = readU64BE(block, 8) ^ sk.kw[1];

  // Rounds 1..6
  d2 ^= camelliaF(d1, sk.k[0]);
  d1 ^= camelliaF(d2, sk.k[1]);
  d2 ^= camelliaF(d1, sk.k[2]);
  d1 ^= camelliaF(d2, sk.k[3]);
  d2 ^= camelliaF(d1, sk.k[4]);
  d1 ^= camelliaF(d2, sk.k[5]);
  d1 = camelliaFL(d1, sk.ke[0]);
  d2 = camelliaFLInv(d2, sk.ke[1]);

  // Rounds 7..12
  d2 ^= camelliaF(d1, sk.k[6]);
  d1 ^= camelliaF(d2, sk.k[7]);
  d2 ^= camelliaF(d1, sk.k[8]);
  d1 ^= camelliaF(d2, sk.k[9]);
  d2 ^= camelliaF(d1, sk.k[10]);
  d1 ^= camelliaF(d2, sk.k[11]);
  d1 = camelliaFL(d1, sk.ke[2]);
  d2 = camelliaFLInv(d2, sk.ke[3]);

  // Rounds 13..18
  d2 ^= camelliaF(d1, sk.k[12]);
  d1 ^= camelliaF(d2, sk.k[13]);
  d2 ^= camelliaF(d1, sk.k[14]);
  d1 ^= camelliaF(d2, sk.k[15]);
  d2 ^= camelliaF(d1, sk.k[16]);
  d1 ^= camelliaF(d2, sk.k[17]);
  d1 = camelliaFL(d1, sk.ke[4]);
  d2 = camelliaFLInv(d2, sk.ke[5]);

  // Rounds 19..24
  d2 ^= camelliaF(d1, sk.k[18]);
  d1 ^= camelliaF(d2, sk.k[19]);
  d2 ^= camelliaF(d1, sk.k[20]);
  d1 ^= camelliaF(d2, sk.k[21]);
  d2 ^= camelliaF(d1, sk.k[22]);
  d1 ^= camelliaF(d2, sk.k[23]);

  const out = new Uint8Array(16);
  writeU64BE(out, 0, d2 ^ sk.kw[2]);
  writeU64BE(out, 8, d1 ^ sk.kw[3]);
  return out;
}

// GF(2^128) multiplication for NIST SP 800-38D GHASH
function ghashMul(xHi: bigint, xLo: bigint, yHi: bigint, yLo: bigint): [bigint, bigint] {
  let zHi = 0n;
  let zLo = 0n;
  let vHi = yHi;
  let vLo = yLo;
  for (let i = 0; i < 128; i++) {
    const bit = i < 64
      ? (xHi >> BigInt(63 - i)) & 1n
      : (xLo >> BigInt(127 - i)) & 1n;
    if (bit === 1n) {
      zHi ^= vHi;
      zLo ^= vLo;
    }
    const lsb = vLo & 1n;
    vLo = ((vLo >> 1n) | ((vHi & 1n) << 63n)) & MASK64;
    vHi = vHi >> 1n;
    if (lsb === 1n) {
      vHi ^= 0xe100000000000000n;
    }
  }
  return [zHi, zLo];
}

function ghash(hBlock: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const hHi = readU64BE(hBlock, 0);
  const hLo = readU64BE(hBlock, 8);
  let yHi = 0n;
  let yLo = 0n;

  const absorb = (data: Uint8Array): void => {
    for (let off = 0; off < data.length; off += 16) {
      const blk = new Uint8Array(16);
      blk.set(data.subarray(off, Math.min(off + 16, data.length)), 0);
      yHi ^= readU64BE(blk, 0);
      yLo ^= readU64BE(blk, 8);
      [yHi, yLo] = ghashMul(yHi, yLo, hHi, hLo);
    }
  };

  absorb(aad);
  absorb(ciphertext);

  const lenBlock = new Uint8Array(16);
  writeU64BE(lenBlock, 0, BigInt(aad.length) * 8n);
  writeU64BE(lenBlock, 8, BigInt(ciphertext.length) * 8n);
  yHi ^= readU64BE(lenBlock, 0);
  yLo ^= readU64BE(lenBlock, 8);
  [yHi, yLo] = ghashMul(yHi, yLo, hHi, hLo);

  const out = new Uint8Array(16);
  writeU64BE(out, 0, yHi);
  writeU64BE(out, 8, yLo);
  return out;
}

function inc32(counter: Uint8Array): void {
  const view = new DataView(counter.buffer, counter.byteOffset, counter.byteLength);
  const next = (view.getUint32(12, false) + 1) >>> 0;
  view.setUint32(12, next, false);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function camellia256GcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (iv.length !== 12) throw new Error('Camellia-256-GCM requires a 12-byte IV');
  const sk = expandCamellia256Key(key);
  const h = camellia256EncryptBlockWithSubkeys(sk, new Uint8Array(16));
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;

  const ctr = new Uint8Array(j0);
  const ct = new Uint8Array(plaintext.length);
  for (let off = 0; off < plaintext.length; off += 16) {
    inc32(ctr);
    const ks = camellia256EncryptBlockWithSubkeys(sk, ctr);
    const take = Math.min(16, plaintext.length - off);
    for (let i = 0; i < take; i++) {
      ct[off + i] = plaintext[off + i] ^ ks[i];
    }
  }

  const s = ghash(h, aad, ct);
  const tagMask = camellia256EncryptBlockWithSubkeys(sk, j0);
  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  for (let i = 0; i < 16; i++) {
    out[ct.length + i] = s[i] ^ tagMask[i];
  }
  return out;
}

export function camellia256GcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (iv.length !== 12) throw new Error('Camellia-256-GCM requires a 12-byte IV');
  if (ciphertextWithTag.length < 16) throw new Error('Camellia-256-GCM ciphertext too short');
  const sk = expandCamellia256Key(key);
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);

  const h = camellia256EncryptBlockWithSubkeys(sk, new Uint8Array(16));
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;

  const s = ghash(h, aad, ct);
  const tagMask = camellia256EncryptBlockWithSubkeys(sk, j0);
  const expectedTag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    expectedTag[i] = s[i] ^ tagMask[i];
  }
  if (!constantTimeEqual(tag, expectedTag)) {
    throw new Error('Camellia-256-GCM authentication tag mismatch');
  }

  const ctr = new Uint8Array(j0);
  const pt = new Uint8Array(ct.length);
  for (let off = 0; off < ct.length; off += 16) {
    inc32(ctr);
    const ks = camellia256EncryptBlockWithSubkeys(sk, ctr);
    const take = Math.min(16, ct.length - off);
    for (let i = 0; i < take; i++) {
      pt[off + i] = ct[off + i] ^ ks[i];
    }
  }
  return pt;
}

// ============================================================================
// 3. Pure-TS RFC 8439 ChaCha20-Poly1305
// ============================================================================

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const keyView = new DataView(key.buffer, key.byteOffset, key.byteLength);
  const nonceView = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  const init = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    keyView.getUint32(0, true), keyView.getUint32(4, true),
    keyView.getUint32(8, true), keyView.getUint32(12, true),
    keyView.getUint32(16, true), keyView.getUint32(20, true),
    keyView.getUint32(24, true), keyView.getUint32(28, true),
    counter >>> 0,
    nonceView.getUint32(0, true), nonceView.getUint32(4, true), nonceView.getUint32(8, true),
  ]);
  const work = new Uint32Array(init);
  for (let i = 0; i < 10; i++) {
    quarterRound(work, 0, 4, 8, 12);
    quarterRound(work, 1, 5, 9, 13);
    quarterRound(work, 2, 6, 10, 14);
    quarterRound(work, 3, 7, 11, 15);
    quarterRound(work, 0, 5, 10, 15);
    quarterRound(work, 1, 6, 11, 12);
    quarterRound(work, 2, 7, 8, 13);
    quarterRound(work, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) {
    outView.setUint32(i * 4, (work[i] + init[i]) >>> 0, true);
  }
  return out;
}

function chacha20Xor(key: Uint8Array, counter: number, nonce: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  let ctr = counter;
  for (let off = 0; off < input.length; off += 64) {
    const ks = chacha20Block(key, ctr++, nonce);
    const take = Math.min(64, input.length - off);
    for (let i = 0; i < take; i++) {
      out[off + i] = input[off + i] ^ ks[i];
    }
  }
  return out;
}

function readLEBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

const POLY1305_P = (1n << 130n) - 5n;
const POLY1305_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

function poly1305Mac(otk: Uint8Array, msg: Uint8Array): Uint8Array {
  const r = readLEBigInt(otk.subarray(0, 16)) & POLY1305_CLAMP;
  const s = readLEBigInt(otk.subarray(16, 32));
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length));
    const n = readLEBigInt(chunk) | (1n << BigInt(chunk.length * 8));
    acc = ((acc + n) * r) % POLY1305_P;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number((acc >> BigInt(i * 8)) & 0xffn);
  }
  return tag;
}

function buildPoly1305Input(aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const padAad = (16 - (aad.length % 16)) % 16;
  const padCt = (16 - (ct.length % 16)) % 16;
  const out = new Uint8Array(aad.length + padAad + ct.length + padCt + 16);
  let off = 0;
  out.set(aad, off);
  off += aad.length + padAad;
  out.set(ct, off);
  off += ct.length + padCt;
  const view = new DataView(out.buffer);
  view.setBigUint64(off, BigInt(aad.length), true);
  view.setBigUint64(off + 8, BigInt(ct.length), true);
  return out;
}

export function chacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error('ChaCha20-Poly1305 requires a 32-byte key');
  if (nonce.length !== 12) throw new Error('ChaCha20-Poly1305 requires a 12-byte nonce');
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20Xor(key, 1, nonce, plaintext);
  const tag = poly1305Mac(otk, buildPoly1305Input(aad, ct));
  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  out.set(tag, ct.length);
  return out;
}

export function chacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error('ChaCha20-Poly1305 requires a 32-byte key');
  if (nonce.length !== 12) throw new Error('ChaCha20-Poly1305 requires a 12-byte nonce');
  if (ciphertextWithTag.length < 16) throw new Error('ChaCha20-Poly1305 ciphertext too short');
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const expectedTag = poly1305Mac(otk, buildPoly1305Input(aad, ct));
  if (!constantTimeEqual(tag, expectedTag)) {
    throw new Error('ChaCha20-Poly1305 authentication tag mismatch');
  }
  return chacha20Xor(key, 1, nonce, ct);
}
