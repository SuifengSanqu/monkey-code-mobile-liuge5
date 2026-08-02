/**
 * 保险库上下文：主密码解锁、本地加密落盘、Cloudflare 云同步、账号/凭证管理。
 *
 * 安全模型：
 * - 主密码只存内存，派生加密密钥；云端与本地落盘均为 AES-256-GCM 密文。
 * - 加密密钥由主密码确定性派生（固定盐 PBKDF2）：同一主密码在任何设备上恒得同一密钥，
 *   因此重装应用 / 新设备用同一主密码即可解开云端数据。
 * - 设置主密码后，派生密钥会持久化到本机（AsyncStorage，base64），启动时自动解锁并拉云同步，
 *   无需再次输入主密码。云端数据槽位 key 由「同步身份（账号邮箱）」派生，与主密码解耦：
 *   同一账号跨设备用相同主密码即可互通；换主密码只重加密、槽位不变，数据不丢。
 * - 忘记主密码 = 数据无法找回（但仍可重置）。
 * - 本地账号（mc.accounts 明文）是运行时工作副本；解锁后以合并结果回写，
 *   AuthProvider 重新加载即同步到界面。
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { getActiveAccountId, getSavedAccounts, replaceSavedAccounts } from '@/auth/AccountStorage';
import {
  bytesEqual,
  decryptWithKey,
  deriveVaultKey,
  deriveLegacySyncKey,
  deriveSyncKey,
  encryptWithKey,
  fromBase64,
  makeVerifier,
  toBase64,
  verifyMasterPassword,
} from './crypto';
import {
  VAULT_KEY,
  VAULT_KEY_DATA,
  VAULT_KEY_SETUP,
  VAULT_KEY_VERIFIER,
  SYNC_KEY_URL,
  SYNC_KEY_TOKEN,
  SYNC_KEY_ACCOUNT,
  emptyVaultData,
  makeCredentialId,
  mergeAccounts,
  mergeCredentials,
  mergeVaultData,
  type SyncConfig,
  type VaultCredential,
  type VaultData,
} from './store';
import { fetchSyncData, pushSyncData, deleteSyncData } from './sync';
import type { SavedAccount } from '@/auth/AccountStorage';

export type VaultStatus = 'unset' | 'locked' | 'unlocked';

export interface UpsertCredentialInput {
  id?: string;
  platform: string;
  token: string;
  note?: string;
}
export interface VaultContextValue {
  ready: boolean;
  status: VaultStatus;
  syncUrl: string | null;
  syncToken: string | null;
  syncAccount: string | null;
  syncConfigured: boolean;
  lastSyncAt: number | null;
  syncError: string | null;
  data: VaultData | null;
  setupVault: (masterPw: string, sync?: SyncConfig) => Promise<void>;
  unlockVault: (masterPw: string) => Promise<void>;
  lockVault: () => void;
  setSyncConfig: (sync: SyncConfig) => Promise<void>;
  saveAndSync: (sync?: SyncConfig) => Promise<void>;
  changeMasterPassword: (oldPw: string, newPw: string) => Promise<void>;
  upsertCredential: (input: UpsertCredentialInput) => Promise<void>;
  removeCredential: (id: string) => Promise<void>;
  syncAccounts: (accounts: SavedAccount[]) => Promise<void>;
  restoreFromCloud: () => Promise<boolean>;
  resetVault: () => Promise<void>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false);
  const [status, setStatus] = useState<VaultStatus>('unset');
  const [syncUrl, setSyncUrl] = useState<string | null>(null);
  const [syncToken, setSyncToken] = useState<string | null>(null);
  const [syncAccount, setSyncAccount] = useState<string | null>(null);
  const [data, setData] = useState<VaultData | null>(null);
  const [lastSyncAt, setLastSyncAt] = useState<number | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const vaultKeyRef = useRef<Uint8Array | null>(null);

  // 启动恢复：读取是否已设置、持久化密钥、同步配置；已有密钥则自动解锁并拉云同步。
  useEffect(() => {
    (async () => {
      try {
        const [setup, keyB64, url, token, account] = await Promise.all([
          AsyncStorage.getItem(VAULT_KEY_SETUP),
          AsyncStorage.getItem(VAULT_KEY),
          AsyncStorage.getItem(SYNC_KEY_URL),
          AsyncStorage.getItem(SYNC_KEY_TOKEN),
          AsyncStorage.getItem(SYNC_KEY_ACCOUNT),
        ]);
        if (url) setSyncUrl(url);
        if (token) setSyncToken(token);
        if (account) setSyncAccount(account);
        if (setup === '1') {
          if (keyB64) {
            vaultKeyRef.current = fromBase64(keyB64);
            setStatus('unlocked');
          } else {
            setStatus('locked');
          }
        }
      } finally {
        setReady(true);
      }
    })();
  }, []);

  const syncConfigured = !!syncUrl && !!syncToken;

  /**
   * 本机所有账号邮箱（当前激活账号优先、去重）。云端槽位 key 由每个邮箱派生，
   * 设备上登录过任一已同步账号，都能从对应槽位拉到完整数据。
   */
  const listAccountEmails = useCallback(async (): Promise<string[]> => {
    const accounts = await getSavedAccounts();
    const activeId = await getActiveAccountId();
    const ordered = [...accounts].sort((a, b) => {
      if (a.id === activeId) return -1;
      if (b.id === activeId) return 1;
      return 0;
    });
    return Array.from(new Set(ordered.map((a) => a.email).filter((e): e is string => !!e)));
  }, []);

  /** 云同步目标邮箱：持久化同步账号优先，其次本机全部账号邮箱。 */
  const syncTargetEmails = useCallback(async (): Promise<string[]> => {
    const emails = await listAccountEmails();
    if (syncAccount && !emails.includes(syncAccount)) return [syncAccount, ...emails];
    return emails;
  }, [listAccountEmails, syncAccount]);

  /** 把密文推送到本机所有账号槽位（任一成功即视为同步成功）。extraEmails 用于补充本机尚未登录的同步邮箱。 */
  const pushAll = useCallback(
    async (cipher: string, url: string | null, token: string | null, extraEmails?: string[]): Promise<void> => {
      if (!url || !token) return;
      const targets = Array.from(new Set([...(extraEmails ?? []), ...(await syncTargetEmails())]));
      if (!targets.length) return;
      let ok = false;
      let lastErr: unknown = null;
      for (const email of targets) {
        try {
          await pushSyncData(url, await deriveSyncKey(email), cipher, token);
          ok = true;
        } catch (e) {
          lastErr = e;
        }
      }
      if (ok) {
        setLastSyncAt(Date.now());
        setSyncError(null);
      } else if (lastErr) {
        setSyncError(lastErr instanceof Error ? lastErr.message : '同步失败，将稍后重试');
      }
    },
    [syncTargetEmails],
  );

  /** 读取旧版按主密码派生的槽位（v1 数据），供迁移。 */
  const fetchLegacyData = useCallback(
    async (url: string, token: string): Promise<{ cipher: string; key: string } | null> => {
      const pw = masterPasswordRef.current;
      if (!pw) return null;
      const legacyKey = await deriveLegacySyncKey(pw);
      try {
        const cipher = await fetchSyncData(url, legacyKey, token);
        return cipher ? { cipher, key: legacyKey } : null;
      } catch {
        return null;
      }
    },
    [],
  );

  /**
   * 拉取并合并本机所有账号槽位的云端数据。
   * 用已派生的密钥解密（v1/v2 密文均可）。
   * strictEmail：该槽位若存在密文但无法用当前密钥解锁则抛错（用于首次开启时防止覆盖）。
   */
  const fetchCloudData = useCallback(
    async (key: Uint8Array, token: string, url: string, strictEmail?: string): Promise<{ data: VaultData | null; legacyKey: string | null }> => {
      const targets = await syncTargetEmails();
      let merged: VaultData | null = null;
      let legacyKey: string | null = null;
      for (const email of targets) {
        const syncKey = await deriveSyncKey(email);
        let cipher: string | null = null;
        try {
          cipher = await fetchSyncData(url, syncKey, token);
        } catch {
          continue; // 网络错误跳过该槽位
        }
        if (!cipher) continue;
        try {
          const parsed = JSON.parse(await decryptWithKey(cipher, key)) as VaultData;
          merged = merged ? mergeVaultData(merged, parsed) : parsed;
        } catch {
          if (strictEmail && email === strictEmail) {
            throw new Error('云端已存在该账号的数据，但无法用当前主密码解锁。请确认主密码与首次设置时一致，或先重置保险库再开启');
          }
          // 其余槽位解不开则跳过（可能是其他主密码的残留槽位）
        }
      }
      // 旧版按主密码派生的槽位（迁移）
      if (!merged) {
        const legacyCipher = await fetchLegacyData(url, token);
        if (legacyCipher) {
          legacyKey = legacyCipher.key;
          try {
            merged = JSON.parse(await decryptWithKey(legacyCipher.cipher, key)) as VaultData;
          } catch {
            merged = null;
          }
        }
      }
      return { data: merged, legacyKey };
    },
    [fetchLegacyData, syncTargetEmails],
  );

  // 解锁后的统一持久化：写本地密文 + 推送到云端（推送失败不阻断本地保存）。
  const persist = useCallback(
    async (next: VaultData): Promise<void> => {
      const key = vaultKeyRef.current;
      if (!key) return;
      const cipher = await encryptWithKey(JSON.stringify(next), key);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      setData(next);
      await pushAll(cipher, syncUrl, syncToken);
    },
    [pushAll, syncUrl, syncToken],
  );

  const setConfigured = useCallback(
    async (sync?: SyncConfig) => {
      const url = sync?.url?.trim() ? sync.url.trim().replace(/\/+$/, '') : null;
      const token = sync?.token?.trim() ? sync.token.trim() : null;
      const account = sync?.account?.trim() ? sync.account.trim() : null;
      if (url) {
        await AsyncStorage.setItem(SYNC_KEY_URL, url);
      } else {
        await AsyncStorage.removeItem(SYNC_KEY_URL);
      }
      if (token) {
        await AsyncStorage.setItem(SYNC_KEY_TOKEN, token);
      } else {
        await AsyncStorage.removeItem(SYNC_KEY_TOKEN);
      }
      if (account) {
        await AsyncStorage.setItem(SYNC_KEY_ACCOUNT, account);
        setSyncAccount(account);
      }
      setSyncUrl(url);
      setSyncToken(token);
      return { url, token };
    },
    [],
  );

  // 合并本地密文与云端密文（账号/凭证各自按时间去重合并），并回写明文账号存储。
  const mergeAndApply = useCallback(
    async (localData: VaultData | null, cloudData: VaultData | null): Promise<VaultData> => {
      const base = localData ?? emptyVaultData();
      const cloud = cloudData ?? emptyVaultData();
      const merged: VaultData = {
        accounts: mergeAccounts(base.accounts, cloud.accounts),
        credentials: mergeCredentials(base.credentials, cloud.credentials),
      };
      await replaceSavedAccounts(merged.accounts);
      return merged;
    },
    [],
  );

  /** 主密码引用：仅用于旧版槽位迁移、修改主密码时的身份校验，不参与新密文的加解密。 */
  const masterPasswordRef = useRef<string | null>(null);

  // 启动自动解锁：持久化密钥就绪后解密本地 + 拉云合并（仅一次，重启后免输主密码）。
  const bootRef = useRef(false);
  useEffect(() => {
    if (!ready || status !== 'unlocked' || bootRef.current) return;
    bootRef.current = true;
    (async () => {
      const key = vaultKeyRef.current;
      if (!key) return;
      const localCipher = await AsyncStorage.getItem(VAULT_KEY_DATA);
      let localData: VaultData | null = null;
      if (localCipher) {
        try {
          localData = JSON.parse(await decryptWithKey(localCipher, key)) as VaultData;
        } catch {
          localData = null; // 本地密文损坏，以云端为准
        }
      }
      let cloudData: VaultData | null = null;
      let legacyKey: string | null = null;
      if (syncUrl && syncToken) {
        try {
          const r = await fetchCloudData(key, syncToken, syncUrl);
          cloudData = r.data;
          legacyKey = r.legacyKey;
        } catch {
          // 云端不可达不阻断，保留本地数据
        }
      }
      const merged = await mergeAndApply(localData, cloudData);
      const cipher = await encryptWithKey(JSON.stringify(merged), key);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      if (syncUrl && syncToken) {
        await pushAll(cipher, syncUrl, syncToken);
        if (legacyKey) {
          try { await deleteSyncData(syncUrl, legacyKey, syncToken); } catch { /* 忽略 */ }
        }
      }
      setData(merged);
    })();
  }, [ready, status, syncUrl, syncToken, fetchCloudData, mergeAndApply, pushAll]);

  const setupVault = useCallback(
    async (masterPw: string, sync?: SyncConfig) => {
      const pw = masterPw.trim();
      if (!pw) throw new Error('请输入主密码');
      if (pw.length < 4) throw new Error('主密码至少 4 位');
      const { url, token } = await setConfigured(sync);
      const verifier = await makeVerifier(pw, 210000);
      const existing = await getSavedAccounts();

      // 同步身份：优先显式传入的同步邮箱，其次本机主账号邮箱（云端槽位 key 由它派生）。
      let identity = sync?.account?.trim() || null;
      if (!identity && url && token) {
        const activeId = await getActiveAccountId();
        const active = existing.find((a) => a.id === activeId);
        identity = (active?.email || existing.find((a) => a.email)?.email) ?? null;
      }
      if (url && token && !identity) {
        throw new Error('云同步需要账号：请填写同步邮箱，或先登录账号再开启');
      }
      if (identity) {
        await AsyncStorage.setItem(SYNC_KEY_ACCOUNT, identity);
        setSyncAccount(identity);
      }

      // 派生并持久化密钥：此后启动自动解锁，无需再输主密码。
      // 用主密码确定性派生（固定盐），保证重装/换设备后同一主密码恒得同一密钥，可解开云端数据。
      const key = await deriveVaultKey(pw);
      await AsyncStorage.setItem(VAULT_KEY, toBase64(key));
      vaultKeyRef.current = key;
      masterPasswordRef.current = pw;

      // 先拉取云端再合并，避免新设备空数据覆盖云端已有数据。
      let cloudData: VaultData | null = null;
      let legacyKey: string | null = null;
      if (url && token) {
        try {
          const r = await fetchCloudData(key, token, url, identity ?? undefined);
          cloudData = r.data;
          legacyKey = r.legacyKey;
        } catch (e) {
          if (e instanceof Error && e.message.includes('无法用当前主密码解锁')) throw e;
          // 云端不可达不阻断开启，保留本地数据
        }
      }

      const merged = await mergeAndApply({ accounts: existing, credentials: [] }, cloudData);
      const cipher = await encryptWithKey(JSON.stringify(merged), key);
      await AsyncStorage.multiSet([
        [VAULT_KEY_SETUP, '1'],
        [VAULT_KEY_VERIFIER, verifier],
        [VAULT_KEY_DATA, cipher],
      ]);
      if (url && token) {
        await pushAll(cipher, url, token, identity ? [identity] : undefined);
        if (legacyKey) {
          try { await deleteSyncData(url, legacyKey, token); } catch { /* 忽略 */ }
        }
      }
      setData(merged);
      setStatus('unlocked');
    },
    [setConfigured, mergeAndApply, fetchCloudData, pushAll],
  );

  const unlockVault = useCallback(
    async (masterPw: string) => {
      const pw = masterPw.trim();
      if (!pw) throw new Error('请输入主密码');
      const verifier = await AsyncStorage.getItem(VAULT_KEY_VERIFIER);
      if (!verifier) throw new Error('尚未设置主密码');
      const ok = await verifyMasterPassword(pw, verifier, 210000);
      if (!ok) throw new Error('主密码不正确');

      // 解锁密钥：优先复用已持久化密钥（兼容旧版随机盐密钥，保证能解开已落盘/云端密文）；
      // 缺失时才从主密码确定性派生（固定盐：同一主密码恒得同一密钥，重装后也能解开云端数据）。
      let key = vaultKeyRef.current;
      const persistedKeyB64 = await AsyncStorage.getItem(VAULT_KEY);
      if (!key && persistedKeyB64) key = fromBase64(persistedKeyB64);
      const verifierKey = await deriveVaultKey(pw);
      if (!key) key = verifierKey;
      vaultKeyRef.current = key;
      masterPasswordRef.current = pw;

      const localCipher = await AsyncStorage.getItem(VAULT_KEY_DATA);
      let localData: VaultData | null = null;
      if (localCipher) {
        try {
          localData = JSON.parse(await decryptWithKey(localCipher, key)) as VaultData;
        } catch {
          // 候选密钥解不开（持久化密钥与数据失配等）：回退到 verifier 确定性密钥。
          if (!bytesEqual(key, verifierKey)) {
            try {
              localData = JSON.parse(await decryptWithKey(localCipher, verifierKey)) as VaultData;
              key = verifierKey;
              vaultKeyRef.current = key;
            } catch {
              localData = null; // 本地密文损坏，以云端为准
            }
          } else {
            localData = null;
          }
        }
      }

      // 持久化最终采用的密钥：此后启动自动解锁使用同一密钥。
      await AsyncStorage.setItem(VAULT_KEY, toBase64(key));

      let cloudData: VaultData | null = null;
      let legacyKey: string | null = null;
      const url = syncUrl;
      const token = syncToken;
      if (url && token) {
        try {
          const r = await fetchCloudData(key, token, url);
          cloudData = r.data;
          legacyKey = r.legacyKey;
        } catch {
          // 云端不可达不阻断解锁，保留本地数据
        }
      }

      const merged = await mergeAndApply(localData, cloudData);
      const cipher = await encryptWithKey(JSON.stringify(merged), key);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      if (url && token) {
        await pushAll(cipher, url, token);
        if (legacyKey) {
          // 旧槽位数据已迁移，清理旧槽位
          try { await deleteSyncData(url, legacyKey, token); } catch { /* 忽略 */ }
        }
      }
      setData(merged);
      setStatus('unlocked');
    },
    [syncUrl, syncToken, mergeAndApply, fetchCloudData, pushAll],
  );

  const lockVault = useCallback(() => {
    vaultKeyRef.current = null;
    masterPasswordRef.current = null;
    setData(null);
    setStatus('locked');
  }, []);

  const setSyncConfig = useCallback(
    async (sync: SyncConfig) => {
      const { url, token } = await setConfigured(sync);
      if (!url || !token || !vaultKeyRef.current) return;
      const explicit = sync?.account?.trim();
      let next: VaultData;
      if (data) next = data;
      else next = { accounts: await getSavedAccounts(), credentials: [] };
      const cipher = await encryptWithKey(JSON.stringify(next), vaultKeyRef.current);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      setData(next);
      await pushAll(cipher, url, token, explicit ? [explicit] : undefined);
    },
    [setConfigured, data, pushAll],
  );

  /** 保存当前配置并立即从云端拉取合并一次（「保存」按钮语义）。 */
  const saveAndSync = useCallback(
    async (sync?: SyncConfig) => {
      const key = vaultKeyRef.current;
      if (!key) return;
      if (sync) await setConfigured(sync);
      const url = sync?.url?.trim() ? sync.url.trim().replace(/\/+$/, '') : syncUrl;
      const token = sync?.token?.trim() ? sync.token.trim() : syncToken;
      if (url && token) {
        try {
          const r = await fetchCloudData(key, token, url);
          const merged = await mergeAndApply(data, r.data);
          const cipher = await encryptWithKey(JSON.stringify(merged), key);
          await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
          setData(merged);
          await pushAll(cipher, url, token, sync?.account?.trim() ? [sync.account.trim()] : undefined);
        } catch (e) {
          if (e instanceof Error && e.message.includes('无法用当前主密码解锁')) throw e;
          // 云端不可达：仅保存本地配置
          const next = data ?? { accounts: await getSavedAccounts(), credentials: [] };
          const cipher = await encryptWithKey(JSON.stringify(next), key);
          await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
          setData(next);
        }
      } else {
        const next = data ?? { accounts: await getSavedAccounts(), credentials: [] };
        const cipher = await encryptWithKey(JSON.stringify(next), key);
        await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
        setData(next);
      }
    },
    [syncUrl, syncToken, data, setConfigured, mergeAndApply, fetchCloudData, pushAll],
  );

  const changeMasterPassword = useCallback(
    async (oldPw: string, newPw: string) => {
      const verifier = await AsyncStorage.getItem(VAULT_KEY_VERIFIER);
      if (!verifier) throw new Error('尚未设置主密码');
      const ok = await verifyMasterPassword(oldPw.trim(), verifier, 210000);
      if (!ok) throw new Error('当前主密码不正确');
      const pw = newPw.trim();
      if (!pw) throw new Error('请输入新主密码');
      if (pw.length < 4) throw new Error('新主密码至少 4 位');
      if (!data) throw new Error('保险库未解锁');
      const newVerifier = await makeVerifier(pw, 210000);
      const key = await deriveVaultKey(pw);
      await AsyncStorage.multiSet([
        [VAULT_KEY_VERIFIER, newVerifier],
        [VAULT_KEY, toBase64(key)],
      ]);
      vaultKeyRef.current = key;
      masterPasswordRef.current = pw;
      const cipher = await encryptWithKey(JSON.stringify(data), key);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      // 云端槽位 key 由账号派生，与主密码无关：改密只用新密码重加密并写回同一槽位，
      // 不再产生新的云端空槽（旧版本此处会派生新 key，导致数据"消失"）。
      const url = syncUrl;
      const token = syncToken;
      if (url && token) {
        await pushAll(cipher, url, token);
      }
    },
    [data, syncUrl, syncToken, pushAll],
  );

  const upsertCredential = useCallback(
    async (input: UpsertCredentialInput) => {
      if (!data || !vaultKeyRef.current) return;
      const platform = input.platform.trim();
      const token = input.token.trim();
      if (!platform) throw new Error('请输入平台名称');
      if (!token) throw new Error('请输入 Token');
      const now = Date.now();
      let credentials: VaultCredential[];
      if (input.id) {
        credentials = data.credentials.map((c) =>
          c.id === input.id ? { ...c, platform, token, note: input.note?.trim(), updatedAt: now } : c,
        );
      } else {
        const entry: VaultCredential = { id: makeCredentialId(), platform, token, note: input.note?.trim(), createdAt: now, updatedAt: now };
        credentials = [entry, ...data.credentials];
      }
      await persist({ ...data, credentials });
    },
    [data, persist],
  );

  const removeCredential = useCallback(
    async (id: string) => {
      if (!data) return;
      await persist({ ...data, credentials: data.credentials.filter((c) => c.id !== id) });
    },
    [data, persist],
  );

  const syncAccounts = useCallback(
    async (accounts: SavedAccount[]) => {
      if (!data || !vaultKeyRef.current) return;
      await persist({ ...data, accounts });
    },
    [data, persist],
  );

  const restoreFromCloud = useCallback(async (): Promise<boolean> => {
    const key = vaultKeyRef.current;
    if (!key) return false;
    const url = syncUrl;
    if (!url) throw new Error('尚未配置同步地址');
    const token = syncToken;
    if (!token) throw new Error('尚未配置同步 Token');
    const r = await fetchCloudData(key, token, url);
    if (!r.data) return false;
    const merged = await mergeAndApply(data, r.data);
    await persist(merged);
    return true;
  }, [syncUrl, syncToken, data, persist, mergeAndApply, fetchCloudData]);

  const resetVault = useCallback(async () => {
    const url = syncUrl;
    const token = syncToken;
    if (url && token) {
      const targets = await syncTargetEmails();
      for (const email of targets) {
        try {
          await deleteSyncData(url, await deriveSyncKey(email), token);
        } catch { /* 云端清理失败不阻断 */ }
      }
    }
    vaultKeyRef.current = null;
    masterPasswordRef.current = null;
    await AsyncStorage.multiRemove([VAULT_KEY_SETUP, VAULT_KEY_VERIFIER, VAULT_KEY_DATA, VAULT_KEY, SYNC_KEY_URL, SYNC_KEY_TOKEN, SYNC_KEY_ACCOUNT]);
    setSyncUrl(null);
    setSyncToken(null);
    setSyncAccount(null);
    setData(null);
    setLastSyncAt(null);
    setSyncError(null);
    setStatus('unset');
  }, [syncUrl, syncToken, syncTargetEmails]);

  const value = useMemo<VaultContextValue>(
    () => ({
      ready,
      status,
      syncUrl,
      syncToken,
      syncAccount,
      syncConfigured,
      lastSyncAt,
      syncError,
      data,
      setupVault,
      unlockVault,
      lockVault,
      setSyncConfig,
      saveAndSync,
      changeMasterPassword,
      upsertCredential,
      removeCredential,
      syncAccounts,
      restoreFromCloud,
      resetVault,
    }),
    [ready, status, syncUrl, syncToken, syncAccount, syncConfigured, lastSyncAt, syncError, data, setupVault, unlockVault, lockVault, setSyncConfig, saveAndSync, changeMasterPassword, upsertCredential, removeCredential, syncAccounts, restoreFromCloud, resetVault],
  );

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault 必须在 VaultProvider 内使用');
  return ctx;
}
