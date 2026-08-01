/**
 * 保险库上下文：主密码解锁、本地加密落盘、Cloudflare 云同步、账号/凭证管理。
 *
 * 安全模型：
 * - 主密码只存内存，派生密钥与同步标识；云端与本地落盘均为 AES-256-GCM 密文。
 * - 忘记主密码 = 数据无法找回。
 * - 本地账号（mc.accounts 明文）是运行时工作副本；解锁后以合并结果回写，
 *   AuthProvider 重新加载即同步到界面。
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { getSavedAccounts, replaceSavedAccounts } from '@/auth/AccountStorage';
import { decryptString, deriveSyncId, encryptString, makeVerifier, verifyMasterPassword } from './crypto';
import {
  VAULT_KEY_DATA,
  VAULT_KEY_SETUP,
  VAULT_KEY_VERIFIER,
  SYNC_KEY_URL,
  SYNC_KEY_TOKEN,
  emptyVaultData,
  makeCredentialId,
  mergeAccounts,
  mergeCredentials,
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
  const [data, setData] = useState<VaultData | null>(null);
  const [lastSyncAt, setLastSyncAt] = useState<number | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const masterPwRef = useRef<string | null>(null);
  const syncIdRef = useRef<string | null>(null);

  // 启动恢复：读取是否已设置、同步配置。
  useEffect(() => {
    (async () => {
      try {
        const [setup, url, token] = await Promise.all([
          AsyncStorage.getItem(VAULT_KEY_SETUP),
          AsyncStorage.getItem(SYNC_KEY_URL),
          AsyncStorage.getItem(SYNC_KEY_TOKEN),
        ]);
        if (setup === '1') setStatus('locked');
        if (url) setSyncUrl(url);
        if (token) setSyncToken(token);
      } finally {
        setReady(true);
      }
    })();
  }, []);

  const syncConfigured = !!syncUrl && !!syncToken;

  // 解锁后的统一持久化：写本地密文 + 推送到云端（推送失败不阻断本地保存）。
  const persist = useCallback(
    async (next: VaultData): Promise<void> => {
      const pw = masterPwRef.current;
      if (!pw) return;
      const cipher = await encryptString(JSON.stringify(next), pw);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      setData(next);
      const url = syncUrl;
      const token = syncToken;
      const syncId = syncIdRef.current;
      if (url && token && syncId) {
        try {
          await pushSyncData(url, syncId, cipher, token);
          setLastSyncAt(Date.now());
          setSyncError(null);
        } catch (e) {
          setSyncError(e instanceof Error ? e.message : '同步失败，将稍后重试');
        }
      }
    },
    [syncUrl, syncToken],
  );

  const setConfigured = useCallback(
    async (sync?: SyncConfig) => {
      const url = sync?.url?.trim() ? sync.url.trim().replace(/\/+$/, '') : null;
      const token = sync?.token?.trim() ? sync.token.trim() : null;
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
      setSyncUrl(url);
      setSyncToken(token);
      return { url, token };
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
      const initial: VaultData = { accounts: existing, credentials: [] };
      const cipher = await encryptString(JSON.stringify(initial), pw);
      masterPwRef.current = pw;
      syncIdRef.current = await deriveSyncId(pw);
      await AsyncStorage.multiSet([
        [VAULT_KEY_SETUP, '1'],
        [VAULT_KEY_VERIFIER, verifier],
        [VAULT_KEY_DATA, cipher],
      ]);
      setSyncUrl(url);
      setSyncToken(token);
      if (url && token) {
        try {
          await pushSyncData(url, syncIdRef.current, cipher, token);
          setLastSyncAt(Date.now());
          setSyncError(null);
        } catch (e) {
          setSyncError(e instanceof Error ? e.message : '同步失败，将稍后重试');
        }
      }
      setData(initial);
      setStatus('unlocked');
    },
    [setConfigured],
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

  const unlockVault = useCallback(
    async (masterPw: string) => {
      const pw = masterPw.trim();
      if (!pw) throw new Error('请输入主密码');
      const verifier = await AsyncStorage.getItem(VAULT_KEY_VERIFIER);
      if (!verifier) throw new Error('尚未设置主密码');
      const ok = await verifyMasterPassword(pw, verifier, 210000);
      if (!ok) throw new Error('主密码不正确');
      const syncId = await deriveSyncId(pw);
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
      syncIdRef.current = syncId;

      let cloudData: VaultData | null = null;
      const url = syncUrl;
      const token = syncToken;
      if (url) {
        try {
          const cloudCipher = await fetchSyncData(url, syncId, token ?? undefined);
          if (cloudCipher) cloudData = JSON.parse(await decryptString(cloudCipher, pw)) as VaultData;
        } catch {
          // 云端不可达不阻断解锁，保留本地数据
        }
      }

      const merged = await mergeAndApply(localData, cloudData);
      const cipher = await encryptString(JSON.stringify(merged), pw);
      await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
      if (url && token && syncId) {
        try {
          await pushSyncData(url, syncId, cipher, token);
          setLastSyncAt(Date.now());
          setSyncError(null);
        } catch (e) {
          setSyncError(e instanceof Error ? e.message : '同步失败，将稍后重试');
        }
      }
      setData(merged);
      setStatus('unlocked');
    },
    [syncUrl, syncToken, mergeAndApply],
  );

  const lockVault = useCallback(() => {
    masterPwRef.current = null;
    syncIdRef.current = null;
    setData(null);
    setStatus('locked');
  }, []);

  const setSyncConfig = useCallback(
    async (sync: SyncConfig) => {
      const { url, token } = await setConfigured(sync);
      if (url && token && masterPwRef.current && syncIdRef.current) {
        let next: VaultData;
        if (data) next = data;
        else next = { accounts: await getSavedAccounts(), credentials: [] };
        const cipher = await encryptString(JSON.stringify(next), masterPwRef.current);
        await AsyncStorage.setItem(VAULT_KEY_DATA, cipher);
        setData(next);
        try {
          await pushSyncData(url, syncIdRef.current, cipher, token);
          setLastSyncAt(Date.now());
          setSyncError(null);
        } catch (e) {
          setSyncError(e instanceof Error ? e.message : '同步失败，将稍后重试');
        }
      }
    },
    [setConfigured, data],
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
      syncIdRef.current = await deriveSyncId(pw);
      await AsyncStorage.multiSet([
        [VAULT_KEY_VERIFIER, verifier],
        [VAULT_KEY_DATA, cipher],
      ]);
      const url = syncUrl;
      const token = syncToken;
      const syncId = syncIdRef.current;
      if (url && token && syncId) {
        try {
          await pushSyncData(url, syncId, cipher, token);
          setLastSyncAt(Date.now());
          setSyncError(null);
        } catch (e) {
          setSyncError(e instanceof Error ? e.message : '同步失败，将稍后重试');
        }
      }
    },
    [data, syncUrl, syncToken],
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
    if (!masterPwRef.current || !syncIdRef.current) return false;
    const url = syncUrl;
    if (!url) throw new Error('尚未配置同步地址');
    const cloudCipher = await fetchSyncData(url, syncIdRef.current, syncToken ?? undefined);
    if (!cloudCipher) return false;
    const cloudData = JSON.parse(await decryptString(cloudCipher, masterPwRef.current)) as VaultData;
    const merged = await mergeAndApply(data, cloudData);
    await persist(merged);
    return true;
  }, [syncUrl, syncToken, data, persist, mergeAndApply]);

  const resetVault = useCallback(async () => {
    const url = syncUrl;
    const token = syncToken;
    const syncId = syncIdRef.current;
    if (url && token && syncId) {
      try { await deleteSyncData(url, syncId, token); } catch { /* 云端清理失败不阻断 */ }
    }
    masterPwRef.current = null;
    syncIdRef.current = null;
    await AsyncStorage.multiRemove([VAULT_KEY_SETUP, VAULT_KEY_VERIFIER, VAULT_KEY_DATA, SYNC_KEY_URL, SYNC_KEY_TOKEN]);
    setSyncUrl(null);
    setSyncToken(null);
    setData(null);
    setLastSyncAt(null);
    setSyncError(null);
    setStatus('unset');
  }, [syncUrl, syncToken]);

  const value = useMemo<VaultContextValue>(
    () => ({
      ready,
      status,
      syncUrl,
      syncToken,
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
    [ready, status, syncUrl, syncToken, syncConfigured, lastSyncAt, syncError, data, setupVault, unlockVault, lockVault, setSyncConfig, changeMasterPassword, upsertCredential, removeCredential, syncAccounts, restoreFromCloud, resetVault],
  );

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault 必须在 VaultProvider 内使用');
  return ctx;
}
