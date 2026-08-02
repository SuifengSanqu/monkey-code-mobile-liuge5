/**
 * 保险库数据模型与纯函数（合并 / id 生成）。
 * 持久化与加解密在 VaultContext 中组装。
 */
import type { SavedAccount } from '@/auth/AccountStorage';

export interface VaultCredential {
  id: string;
  platform: string;
  token: string;
  note?: string;
  createdAt: number;
  updatedAt: number;
}

export interface VaultData {
  accounts: SavedAccount[];
  credentials: VaultCredential[];
}

export interface SyncConfig {
  /** Workers 地址，如 https://xxx.workers.dev */
  url: string;
  /** Workers 的写鉴权 token，随配置保存。 */
  token?: string;
  /** 同步身份（账号邮箱），用于派生云端数据槽位 key；缺省时取本机主账号邮箱。 */
  account?: string;
}

// AsyncStorage keys
export const VAULT_KEY_SETUP = 'mc.vault.setup';
export const VAULT_KEY_VERIFIER = 'mc.vault.verifier';
export const VAULT_KEY_DATA = 'mc.vault.data';
export const VAULT_KEY = 'mc.vault.key'; // 派生的 AES 密钥（base64），持久化后启动可免解锁自动同步
export const SYNC_KEY_URL = 'mc.sync.url';
export const SYNC_KEY_TOKEN = 'mc.sync.token';
export const SYNC_KEY_ACCOUNT = 'mc.sync.account';

export const MAX_ACCOUNTS = 10;

export function makeCredentialId(): string {
  return `cred_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * 合并本地与云端的凭证列表（id 级去重，updatedAt 新者优先）。
 */
export function mergeCredentials(local: VaultCredential[], cloud: VaultCredential[]): VaultCredential[] {
  const byId = new Map<string, VaultCredential>(local.map((c) => [c.id, c]));
  for (const c of cloud) {
    const existing = byId.get(c.id);
    if (!existing || (c.updatedAt || 0) > (existing.updatedAt || 0)) byId.set(c.id, c);
  }
  return Array.from(byId.values()).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
}

/**
 * 合并本地与云端的账号列表（id 级去重，savedAt 新者优先，本地与云端平等竞争）。
 * 无 id 的云端条目按 email 去重后以临时 id 补进来（避免重复导入同账号）。
 * 返回按 savedAt 降序、截断到 MAX_ACCOUNTS 的列表。
 */
export function mergeAccounts(local: SavedAccount[], cloud: SavedAccount[]): SavedAccount[] {
  const byId = new Map<string, SavedAccount>();
  for (const a of local) if (a.id) byId.set(a.id, a);
  for (const a of cloud) {
    if (!a.id) {
      if (!local.some((x) => x.email === a.email)) byId.set(`tmp_${a.savedAt}_${a.email}`, a);
      continue;
    }
    const existing = byId.get(a.id);
    if (!existing || (a.savedAt || 0) > (existing.savedAt || 0)) byId.set(a.id, a);
  }
  const merged = Array.from(byId.values()).sort((a, b) => (b.savedAt || 0) - (a.savedAt || 0));
  return merged.slice(0, MAX_ACCOUNTS);
}

/**
 * 合并两份 VaultData（用于合并多个云端账号槽位的数据副本），
 * 账号/凭证各自按 id + 时间戳去重，不写本地存储。
 */
export function mergeVaultData(a: VaultData, b: VaultData): VaultData {
  return {
    accounts: mergeAccounts(a.accounts, b.accounts),
    credentials: mergeCredentials(a.credentials, b.credentials),
  };
}

export function emptyVaultData(): VaultData {
  return { accounts: [], credentials: [] };
}
