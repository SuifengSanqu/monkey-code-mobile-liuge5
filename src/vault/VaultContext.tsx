/**
 * 保险库上下文：主密码解锁、本地加密落盘、Cloudflare 云同步、账号/凭证管理。
 *
 * 安全模型：
 * - 主密码只存内存，派生加密密钥；云端与本地落盘均为 AES-256-GCM 密文。
 * - 云端数据槽位 key 由「同步身份（账号邮箱）」派生，与主密码解耦：
 *   同一账号跨设备用相同主密码即可互通；换主密码只重加密、槽位不变，数据不丢。
 * - 忘记主密码 = 数据无法找回。
 * - 本地账号（mc.accounts 明文）是运行时工作副本；解锁后以合并结果回写，
 *   AuthProvider 重新加载即同步到界面。
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { getActiveAccountId, getSavedAccounts, replaceSavedAccounts } from '@/auth/AccountStorage';
import { decryptString, deriveLegacySyncKey, deriveSyncKey, encryptString, makeVerifier, verifyMasterPassword } from './crypto';
import {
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

  const masterPwRef = useRef<string | null>(null);
  const syncKeyRef = useRef<string | null>(null);

  // 启动恢复：读取是否已设置、同步配置。
  useEffect(() => {
    (async () => {
      try {
        const [setup, url, token, account] = await Promise.all([
          AsyncStorage.getItem(VAULT_KEY_SETUP),
          AsyncStorage.getItem(SYNC_KEY_URL),
          AsyncStorage.getItem(SYNC_KEY_TOKEN),
          AsyncStorage.getItem(SYNC_KEY_ACCOUNT),
        ]);
        if (setup === '1') setStatus('locked');
        if (url) setSyncUrl(url);
        if (token) setSyncToken(token);
        if (account) setSyncAccount(account);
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

  /**
   * 拉取并合并本机所有账号槽位的云端数据。
   * strictEmail：该槽位若存在密文但无法用当前主密码解锁则抛错（用于首次开启时防止覆盖）。
   */
  const fetchCloudData = useCallback(
    async (pw: string, token: string, url: string, strictEmail?: string): Promise<{ data: VaultData | null; legacyKey: string | null }> => {
      const targets = await syncTargetEmails();
      let merged: VaultData | null = null;
      let legacyKey: string | null = null;
      for (const email of targets) {
        const key = await deriveSyncKey(email);
        let cipher: string | null = null;
        try {
          cipher = await fetchSyncData(url, key, token);
        } catch {
          continue; // 网络错误跳过该槽位
        }
        if (!cipher) continue;
        try {
          const parsed = JSON.parse(await decryptString(cipher, pw)) as VaultData;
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
        legacyKey = await deriveLegacySyncKey(pw);
        try {
          const legacyCipher = await fetchSyncData(url, legacyKey, token);
          if (legacyCipher) {
            merged = JSON.parse(await decryptString(legacyCipher, pw)) as VaultData;
          } else {
            legacyKey = null;
          }
        } catch {
          legacyKey = null;
        }
      }
      return { data: merged, legacyKey };
    },
    [syncTargetEmails],
  );

  // 解锁后的统一持久化：写本地密文 + 推送到云端（推送失败不阻断本地保存）。
  const persist = useCallback(
    async (next: VaultData): Promise<void> => {
      const pw = masterPwRef.current;
      if (!pw) return;
      const cipher = await encryptString(JSON.stringify(next), pw);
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

  /**
   * 解析同步身份（账号邮箱）：优先持久化的同步账号，其次本机主账号（当前激活账号优先）。
   * 云端数据槽位 key 由该身份派生，与主密码无关。
   */
  const resolveSyncIdentity = useCallback(async (): Promise<string | null> => {
    if (syncAccount) return syncAccount;
    const accounts = await getSavedAccounts();
    const activeId = await getActiveAccountId();
    const active = accounts.find((a) => a.id === activeId);
    if (active?.email) return active.email;
    return accounts.find((a) => a.email)?.email ?? null;
  }, [syncAccount]);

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

      // 先拉取云端再合并，避免新设备空数据覆盖云端已有数据。
      let cloudData: VaultData | null = null;
      let legacyKey: string | null = null;
      if (url && token) {
        try {
          const r = await fetchCloudData(pw, token, url, identity ?? undefined);
          cloudData = r.data;
          legacyKey = r.legacyKey;
        } catch (e) {
          if (e instanceof Error && e.message.includes('无法用当前主密码解锁')) throw e;
          // 云端不可达不阻断开启，保留本地数据
        }
      }

      const merged = await mergeAndApply({ accounts: existing, credentials: [] }, cloudData);
      const cipher = await encryptString(JSON.stringify(merged), pw);
      masterPwRef.current = pw;
      syncKeyRef.current = identity ? await deriveSyncKey(identity) : null;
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

      const localCipher = await AsyncStorage.getItem(VAULT_KEY_DATA);
      let localData: VaultData | null = null;
      if (localCipher) {
        try {
          localData = JSON.parse(await decryptString(localCipher, pw)) as VaultData;
        } catch {
          localData = null; // 本地密文损坏，以云端为准
        }
      }
      masterPwRef.current = pw;

      const identity = await resolveSyncIdentity();
      syncKeyRef.current = identity ? await deriveSyncKey(identity) : null;

      let cloudData: VaultData | null = null;
      let legacyKey: string | null = null; // 旧版按主密码派生的槽位，命中后迁移到新槽位
      const url = syncUrl;
      const token = syncToken;
      if (url && token) {
        try {
          const r = await fetchCloudData(pw, token, url);
          cloudData = r.data;
          legacyKey = r.legacyKey;
        } catch {
          // 云端不可达不阻断解锁，保留本地数据
        }
      }

      const merged = await mergeAndApply(localData, cloudData);
      const cipher = await encryptString(JSON.stringify(merged), pw);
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
    [syncUrl, syncToken, mergeAndApply, resolveSyncIdentity, fetchCloudData, pushAll],
  );

  const lockVault = useCallback(() => {
    masterPwRef.current = null;
    syncKeyRef.current = null;
    setData(null);
    setStatus('locked');
  }, []);

  const setSyncConfig = useCallback(
    async (sync: SyncConfig) => {
      const { url, token } = await setConfigured(sync);
      if (!url || !token || !masterPwRef.current) return;
      const explicit = sync?.account?.trim();
      syncKeyRef.current = explicit ? await deriveSyncKey(explicit) : null;
      let next: VaultData;
      if (data) next = data;
      else next = { accounts: await getSavedAccounts(), credentials: [] };
      const cipher = await encryptString(JSON.stringify(next), masterPwRef.current);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      setData(next);
      await pushAll(cipher, url, token, explicit ? [explicit] : undefined);
    },
    [setConfigured, data, pushAll],
  );

  const changeMasterPassword = useCallback(
    async (oldPw: string, newPw: string) => {
      if (masterPwRef.current !== oldPw.trim()) throw new Error('当前主密码不正确');
      const pw = newPw.trim();
      if (!pw) throw new Error('请输入新主密码');
      if (pw.length < 4) throw new Error('新主密码至少 4 位');
      if (!data) throw new Error('保险库未解锁');
      const verifier = await makeVerifier(pw, 210000);
      const cipher = await encryptString(JSON.stringify(data), pw);
      masterPwRef.current = pw;
      await AsyncStorage.multiSet([
        [VAULT_KEY_VERIFIER, verifier],
        [VAULT_KEY_DATA, cipher],
      ]);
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
      if (!data || !masterPwRef.current) return;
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
      if (!data || !masterPwRef.current) return;
      await persist({ ...data, accounts });
    },
    [data, persist],
  );

  const restoreFromCloud = useCallback(async (): Promise<boolean> => {
    if (!masterPwRef.current) return false;
    const url = syncUrl;
    if (!url) throw new Error('尚未配置同步地址');
    const token = syncToken;
    if (!token) throw new Error('尚未配置同步 Token');
    const r = await fetchCloudData(masterPwRef.current, token, url);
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
    masterPwRef.current = null;
    syncKeyRef.current = null;
    await AsyncStorage.multiRemove([VAULT_KEY_SETUP, VAULT_KEY_VERIFIER, VAULT_KEY_DATA, SYNC_KEY_URL, SYNC_KEY_TOKEN, SYNC_KEY_ACCOUNT]);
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
      changeMasterPassword,
      upsertCredential,
      removeCredential,
      syncAccounts,
      restoreFromCloud,
      resetVault,
    }),
    [ready, status, syncUrl, syncToken, syncAccount, syncConfigured, lastSyncAt, syncError, data, setupVault, unlockVault, lockVault, setSyncConfig, changeMasterPassword, upsertCredential, removeCredential, syncAccounts, restoreFromCloud, resetVault],
  );

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault 必须在 VaultProvider 内使用');
  return ctx;
}
