/**
 * 保险库加密：AES-256-GCM + PBKDF2-HMAC-SHA256 派生密钥。
 *
 * 密钥只由主密码派生，从不上传；云端与本地落盘的都是密文。
 * 运行时优先 react-native-quick-crypto（JSI 原生，速度快），
 * jest / Node 环境回退 node:crypto，保证两端一致、可测。
 */
export const PBKDF2_ITERATIONS = 210000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const KEY_BYTES = 32;
const CIPHER = 'aes-256-gcm';
const DIGEST = 'sha256';

export interface EncryptedPayload {
  v: 1;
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

/** 加密 JSON 字符串 → 可落盘/上云的密文字符串。 */
export async function encryptString(plaintext: string, masterPw: string, iterations: number = PBKDF2_ITERATIONS): Promise<string> {
  const c = loadBackend();
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = await deriveKey(masterPw, salt, iterations);
  const cipher = c.createCipheriv(CIPHER, key, iv);
  const pt = toBytes(plaintext);
  const parts: Uint8Array[] = [];
  if (pt.length) parts.push(cipher.update(pt));
  parts.push(cipher.final());
  const tag = cipher.getAuthTag();
  const ct = concat(parts);
  const payload: EncryptedPayload = {
    v: 1,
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
  const c = loadBackend();
  let payload: EncryptedPayload;
  try {
    payload = JSON.parse(cipherText) as EncryptedPayload;
  } catch {
    throw new Error('保险库数据损坏');
  }
  if (!payload || payload.v !== 1 || !payload.salt || !payload.iv || !payload.ct || !payload.tag) {
    throw new Error('保险库数据格式不正确');
  }
  const salt = fromBase64(payload.salt);
  const iv = fromBase64(payload.iv);
  const key = await deriveKey(masterPw, salt, payload.iter || PBKDF2_ITERATIONS);
  const decipher = c.createDecipheriv(CIPHER, key, iv);
  decipher.setAuthTag(fromBase64(payload.tag));
  const ct = fromBase64(payload.ct);
  const parts: Uint8Array[] = [];
  if (ct.length) parts.push(decipher.update(ct));
  parts.push(decipher.final());
  const plain = concat(parts);
  let out = '';
  for (const b of plain) out += String.fromCharCode(b);
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
