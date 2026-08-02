/**
 * 保险库加密：AES-256-GCM + PBKDF2-HMAC-SHA256 派生密钥。
 *
 * 密钥只由主密码派生，从不上传；云端与本地落盘的都是密文。
 * 运行时优先 react-native-quick-crypto（JSI 原生，速度快），
 * jest / Node 环境回退 node:crypto，保证两端一致、可测。
 *
 * 编码说明：
 * - v1：明文按 `charCodeAt` 逐字节编码（旧版）。非 ASCII 字符（中文等）会被
 *   截断成低 8 位，解密后变成乱码。此格式仅用于读取历史数据。
 * - v2：明文按 UTF-8 编码（新版），支持中文/emoji/任意组合，无损往返。
 *   新写入的密文一律 v2。
 */
export const PBKDF2_ITERATIONS = 210000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const KEY_BYTES = 32;
const CIPHER = 'aes-256-gcm';
const DIGEST = 'sha256';
const FORMAT_V1 = 1;
const FORMAT_V2 = 2;

export interface EncryptedPayload {
  v: 1 | 2;
  kdf: 'pbkdf2-sha256';
  iter: number;
  salt: string;
  iv: string;
  ct: string;
  tag: string;
}

type Cipher = {
  update(data: Uint8Array): Uint8Array;
  final(): Uint8Array;
  getAuthTag(): Uint8Array;
};
type Decipher = {
  update(data: Uint8Array): Uint8Array;
  final(): Uint8Array;
  setAuthTag(tag: Uint8Array): void;
};
type NodeCryptoLike = {
  pbkdf2Sync(password: Uint8Array, salt: Uint8Array, iterations: number, keylen: number, digest: string): Uint8Array;
  createCipheriv(algorithm: string, key: Uint8Array, iv: Uint8Array): Cipher;
  createDecipheriv(algorithm: string, key: Uint8Array, iv: Uint8Array): Decipher;
  randomBytes(size: number): Uint8Array;
  createHmac(algorithm: string, key: Uint8Array): { update(data: Uint8Array): { digest(): Uint8Array } };
  createHash(algorithm: string): { update(data: Uint8Array): { digest(): Uint8Array } };
};

let backend: NodeCryptoLike | null = null;
let backendError = '';

function pickCrypto(mod: any): NodeCryptoLike | null {
  if (!mod) return null;
  const c = mod?.createCipheriv ? mod : mod?.default ?? null;
  if (!c || typeof c.createCipheriv !== 'function' || typeof c.pbkdf2Sync !== 'function') return null;
  const probe = (() => {
    try {
      const h = c.createHash('sha256');
      h.update(new Uint8Array([0x61]));
      return h.digest().length === 32;
    } catch {
      return false;
    }
  })();
  return probe ? c : null;
}

function loadBackend(): NodeCryptoLike {
  if (backend) return backend;
  try {
    const qc = require('react-native-quick-crypto');
    const picked = pickCrypto(qc);
    if (picked) { backend = picked; return backend; }
  } catch { /* Expo Go / 未打入原生模块 */ }
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const nc = require('crypto');
    const picked = pickCrypto(nc);
    if (picked) { backend = picked; return backend; }
  } catch { /* 无 Node 环境 */ }
  backendError = 'no crypto backend available';
  throw new Error(backendError);
}

function toBytes(s: string | Uint8Array): Uint8Array {
  if (s instanceof Uint8Array) return s;
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i += 1) out[i] = s.charCodeAt(i);
  return out;
}

// ── UTF-8 编解码（纯 JS，不依赖 TextEncoder/TextDecoder，Hermes 兼容）───────
// v2 起明文按 UTF-8 编码，中文/emoji 等非 ASCII 字符无损往返。

export function utf8Encode(s: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i += 1) {
    let cp = s.charCodeAt(i);
    // 处理代理对（emoji 等超出 BMP 的字符）
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return new Uint8Array(bytes);
}

export function utf8Decode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf && i + 1 < bytes.length) {
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f));
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef && i + 2 < bytes.length) {
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f));
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4 && i + 3 < bytes.length) {
      const cp = ((b0 & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
      const c = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (c >> 10), 0xdc00 + (c & 0x3ff));
      i += 4;
    } else {
      // 非法字节：跳过（对应 v1 或损坏数据的兜底）
      i += 1;
    }
  }
  return out;
}

/** v1 旧格式的明文编码（charCodeAt 逐字节，非 ASCII 会被截断）。仅用于读取历史密文。 */
function v1Encode(s: string): Uint8Array {
  return toBytes(s);
}

/** v1 旧格式的明文解码（与 v1Encode 对称）。 */
function v1Decode(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += String.fromCharCode(b);
  return out;
}

/** 按密文版本编码明文。 */
function encodePlain(plaintext: string, v: 1 | 2): Uint8Array {
  return v >= 2 ? utf8Encode(plaintext) : v1Encode(plaintext);
}

/** 按密文版本解码明文。 */
function decodePlain(bytes: Uint8Array, v: 1 | 2): string {
  return v >= 2 ? utf8Decode(bytes) : v1Decode(bytes);
}

// ── Base64（纯 JS，不依赖 global Buffer）────────────────────────────────────
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function toBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? B64_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < bytes.length ? B64_ALPHABET[b2 & 63] : '=';
  }
  return out;
}

export function fromBase64(text: string): Uint8Array {
  const clean = text.replace(/=+$/, '');
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of clean) {
    const idx = B64_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    buffer = (buffer << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function randomBytes(size: number): Uint8Array {
  const r = loadBackend().randomBytes(size);
  return r instanceof Uint8Array ? r : new Uint8Array(r);
}

export async function deriveKey(masterPw: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const c = loadBackend();
  const key = c.pbkdf2Sync(toBytes(masterPw), salt, iterations, KEY_BYTES, DIGEST);
  return key instanceof Uint8Array ? key : new Uint8Array(key);
}

/**
 * 从主密码派生持久化密钥（随机盐 + 默认迭代次数）。
 * 派生密钥存于本机，用于启动免解锁自动解密；主密码本身不落盘。
 */
export async function deriveKeyFromPassword(masterPw: string, iterations: number = PBKDF2_ITERATIONS): Promise<Uint8Array> {
  const salt = randomBytes(SALT_BYTES);
  return deriveKey(masterPw, salt, iterations);
}

/** 主密码校验器：只存 HMAC(key, 固定域)，解锁时重算比对，全程单向。 */
export async function makeVerifier(masterPw: string, iterations: number): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const key = await deriveKey(masterPw, salt, iterations);
  const c = loadBackend();
  const hmac = c.createHmac('sha256', key);
  const digest = hmac.update(toBytes('monkeycode-vault-verifier-v1')).digest();
  const d = digest instanceof Uint8Array ? digest : new Uint8Array(digest);
  return `${toBase64(salt)}.${toBase64(d)}`;
}

/** 校验主密码是否匹配已保存的 verifier。 */
export async function verifyMasterPassword(masterPw: string, verifier: string, iterations: number): Promise<boolean> {
  const dot = verifier.indexOf('.');
  if (dot < 0) return false;
  const salt = fromBase64(verifier.slice(0, dot));
  const expect = fromBase64(verifier.slice(dot + 1));
  const key = await deriveKey(masterPw, salt, iterations);
  const c = loadBackend();
  const hmac = c.createHmac('sha256', key);
  const digest = hmac.update(toBytes('monkeycode-vault-verifier-v1')).digest();
  const d = digest instanceof Uint8Array ? digest : new Uint8Array(digest);
  if (d.length !== expect.length) return false;
  let diff = 0;
  for (let i = 0; i < d.length; i += 1) diff |= d[i] ^ expect[i];
  return diff === 0;
}

/**
 * 从 verifier 提取盐派生密钥：同一主密码 + 同一 verifier 恒得同一密钥。
 * 用于旧设备上沿用已落盘 verifier 的兼容路径。
 */
export async function deriveKeyFromVerifier(masterPw: string, verifier: string, iterations: number = PBKDF2_ITERATIONS): Promise<Uint8Array> {
  const dot = verifier.indexOf('.');
  if (dot < 0) throw new Error('verifier 格式不正确');
  const salt = fromBase64(verifier.slice(0, dot));
  return deriveKey(masterPw, salt, iterations);
}

/**
 * 主密码确定性派生密钥：固定公开盐 + PBKDF2，同一主密码在任何设备上恒得同一密钥。
 * 用于新设置/解锁/改密的加密密钥派生，保证重装应用或换设备后能用同一主密码解开云端数据。
 * （旧实现用 verifier 随机盐派生密钥，盐只存本机，导致跨设备无法重算出同一密钥。）
 */
export async function deriveVaultKey(masterPw: string, iterations: number = PBKDF2_ITERATIONS): Promise<Uint8Array> {
  return deriveKey(masterPw, utf8Encode('monkeycode-vault-key-v2'), iterations);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * 云同步定位标识：由同步身份（账号邮箱）派生，与该账号解耦的独立 256-bit 值。
 * 云端数据按此 key 寻址；换主密码不影响 key（改密只重加密、槽位不变）。
 */
export async function deriveSyncKey(identity: string): Promise<string> {
  const c = loadBackend();
  const hash = c.createHash('sha256');
  const digest = hash.update(toBytes(`monkeycode-sync-account:${identity}`)).digest();
  const d = digest instanceof Uint8Array ? digest : new Uint8Array(digest);
  const b64 = toBase64(d).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `acc_v1_${b64}`;
}

/**
 * 旧版云端槽位标识（由主密码派生）。仅用于解锁时把旧版数据迁移到按账号派生的新槽位，
 * 新版本不再用它寻址。
 */
export async function deriveLegacySyncKey(masterPw: string): Promise<string> {
  const c = loadBackend();
  const hash = c.createHash('sha256');
  const digest = hash.update(toBytes(`monkeycode-sync:${masterPw}`)).digest();
  const d = digest instanceof Uint8Array ? digest : new Uint8Array(digest);
  const b64 = toBase64(d).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `v1_${b64}`;
}

/** 加密 JSON 字符串 → 可落盘/上云的密文字符串（v2，UTF-8）。 */
export async function encryptString(plaintext: string, masterPw: string, iterations: number = PBKDF2_ITERATIONS): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const key = await deriveKey(masterPw, salt, iterations);
  return encryptWithKey(plaintext, key, salt, iterations, FORMAT_V2);
}

/** 用已派生的密钥直接加密（用于持久化派生密钥后的免解锁路径）。 */
export async function encryptWithKey(
  plaintext: string,
  key: Uint8Array,
  salt: Uint8Array = randomBytes(SALT_BYTES),
  iterations: number = PBKDF2_ITERATIONS,
  v: 1 | 2 = FORMAT_V2,
): Promise<string> {
  const c = loadBackend();
  const iv = randomBytes(IV_BYTES);
  const cipher = c.createCipheriv(CIPHER, key, iv);
  const pt = encodePlain(plaintext, v);
  const parts: Uint8Array[] = [];
  if (pt.length) parts.push(cipher.update(pt));
  parts.push(cipher.final());
  const tag = cipher.getAuthTag();
  const ct = concat(parts);
  const payload: EncryptedPayload = {
    v,
    kdf: 'pbkdf2-sha256',
    iter: iterations,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ct: toBase64(ct),
    tag: toBase64(tag),
  };
  return JSON.stringify(payload);
}

/** 解密密文字符串 → JSON 字符串。密码错误 / 密文被篡改都会抛错。 */
export async function decryptString(cipherText: string, masterPw: string): Promise<string> {
  const { payload } = parsePayload(cipherText);
  const salt = fromBase64(payload.salt);
  const key = await deriveKey(masterPw, salt, payload.iter || PBKDF2_ITERATIONS);
  return decryptWithKey(cipherText, key);
}

/** 用已派生的密钥直接解密（v1 按旧 charCodeAt 解码，v2 按 UTF-8 解码）。 */
export async function decryptWithKey(cipherText: string, key: Uint8Array): Promise<string> {
  const c = loadBackend();
  const { payload } = parsePayload(cipherText);
  const iv = fromBase64(payload.iv);
  const decipher = c.createDecipheriv(CIPHER, key, iv);
  decipher.setAuthTag(fromBase64(payload.tag));
  const ct = fromBase64(payload.ct);
  const parts: Uint8Array[] = [];
  if (ct.length) parts.push(decipher.update(ct));
  parts.push(decipher.final());
  const plain = concat(parts);
  return decodePlain(plain, payload.v || FORMAT_V1);
}

function parsePayload(cipherText: string): { payload: EncryptedPayload } {
  let payload: EncryptedPayload;
  try {
    payload = JSON.parse(cipherText) as EncryptedPayload;
  } catch {
    throw new Error('保险库数据损坏');
  }
  if (!payload || (payload.v !== 1 && payload.v !== 2) || !payload.salt || !payload.iv || !payload.ct || !payload.tag) {
    throw new Error('保险库数据格式不正确');
  }
  return { payload };
}

function concat(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
