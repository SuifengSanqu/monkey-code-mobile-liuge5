import AsyncStorage from '@react-native-async-storage/async-storage';
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { obtainCaptchaToken } from '@/api/captcha';
import {
  completeBaizhiOAuthPhoneLogin as apiCompleteBaizhiOAuthPhoneLogin,
  loginBaizhiAlipayApp as apiLoginBaizhiAlipayApp,
  loginBaizhiDouyinApp as apiLoginBaizhiDouyinApp,
  loginBaizhiPhone as apiLoginBaizhiPhone,
  prepareBaizhiAlipayAppLogin as apiPrepareBaizhiAlipayAppLogin,
  sendBaizhiPhoneCodeForToken as apiSendBaizhiPhoneCode,
  type BaizhiAlipayAppAuth,
  type BaizhiAlipayAppLoginResult,
} from '@/api/baizhi';
import {
  appleLogin as apiAppleLogin,
  deleteAccount as apiDeleteAccount,
  DEFAULT_BASE_URL,
  getCheckinStatus,
  getUserStatus,
  login as apiLogin,
  logout as apiLogout,
  setBaseUrl,
  setBasicAuth,
  setUnauthorizedHandler,
  submitCheckin,
} from '@/api/client';
import type { UserStatus } from '@/api/types';
import {
  clearActiveAccountId,
  clearCurrentLoginState,
  getActiveAccountId,
  getSavedAccounts,
  removeAccount,
  saveAccount,
  setActiveAccountId as setStoredActiveAccountId,
  updateAccountMeta,
  type SavedAccount,
} from './AccountStorage';
import { useVault, type VaultContextValue } from '@/vault/VaultContext';

const STORAGE_BASE_URL = 'mc.baseUrl';
const STORAGE_EMAIL = 'mc.email';
const STORAGE_PASSWORD = 'mc.pw';
const STORAGE_BAIZHI_PHONE = 'mc.baizhiPhone';
const STORAGE_BASIC_AUTH = 'mc.basicAuth';
const STORAGE_LOGGED_IN = 'mc.loggedIn';
const STORAGE_APPLE_LOGIN = 'mc.appleLogin'; // 当前登录态是否来自 Apple 登录（注销账号入口只对 Apple 账号开放）

interface AuthState {
  ready: boolean;
  authenticated: boolean;
  appleSession: boolean;
  user: UserStatus | null;
  baseUrl: string;
  basicAuth: string;
  savedEmail: string;
  savedPassword: string;
  savedPhone: string;
  savedAccounts: SavedAccount[];
  activeAccountId: string | null;
  refreshUser: () => Promise<UserStatus>;
  login: (email: string, password: string, targetBaseUrl?: string) => Promise<void>;
  loginWithApple: (params: { identity_token: string; authorization_code?: string; full_name?: string }) => Promise<void>;
  prepareAlipayAppBaizhiLogin: () => Promise<BaizhiAlipayAppAuth>;
  startAlipayAppBaizhiLogin: (code: string, requestId: string) => Promise<BaizhiAlipayAppLoginResult>;
  startDouyinAppBaizhiLogin: (code: string) => Promise<void>;
  sendBaizhiPhoneCode: (phone: string, oauthToken?: string) => Promise<void>;
  completeBaizhiOAuthPhoneLogin: (token: string, phone: string, code: string) => Promise<void>;
  startBaizhiPhoneLogin: (phone: string, code: string) => Promise<void>;
  finishBaizhiOAuthLogin: (targetBaseUrl?: string, phoneToSave?: string) => Promise<void>;
  logout: () => Promise<void>;
  deleteAccount: () => Promise<void>;
  updateBaseUrl: (url: string) => Promise<void>;
  updateBasicAuth: (v: string) => Promise<void>;
  refreshSavedAccounts: () => Promise<void>;
  switchAccount: (account: SavedAccount) => Promise<void>;
  removeSavedAccount: (id: string) => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function hasUserIdentity(u: UserStatus | null | undefined): u is UserStatus {
  return !!u && !!(u.id || u.email || u.username);
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [appleSession, setAppleSession] = useState(false);
  const [user, setUser] = useState<UserStatus | null>(null);
  const [baseUrl, setBaseUrlState] = useState(DEFAULT_BASE_URL);
  const [basicAuth, setBasicAuthState] = useState('');
  const [savedEmail, setSavedEmail] = useState('');
  const [savedPassword, setSavedPassword] = useState('');
  const [savedPhone, setSavedPhone] = useState('');
  const [savedAccounts, setSavedAccounts] = useState<SavedAccount[]>([]);
  const [activeAccountId, setActiveAccountId] = useState<string | null>(null);

  // 保险库同步：用 ref 避免把 vault 塞进 loadSavedAccounts 依赖（vault.data 变化会导致
  // loadSavedAccounts 重建，进而触发启动 effect 重跑，造成无谓的会话校验循环）。
  const vault = useVault();
  const vaultRef = useRef<VaultContextValue | null>(null);
  vaultRef.current = vault;

  const loadSavedAccounts = useCallback(async () => {
    const [accounts, activeId] = await Promise.all([
      getSavedAccounts(),
      getActiveAccountId(),
    ]);
    setSavedAccounts(accounts);
    setActiveAccountId(activeId);
    // 保险库已解锁时，把最新明文账号同步进加密存储并推送云端（未解锁时 no-op）
    void vaultRef.current?.syncAccounts(accounts);
  }, []);

  const doLogout = useCallback(async () => {
    setAuthenticated(false);
    setUser(null);
    setAppleSession(false);
    setActiveAccountId(null);
    await Promise.all([
      AsyncStorage.setItem(STORAGE_LOGGED_IN, '0'),
      clearCurrentLoginState(),
    ]);
    await apiLogout();
  }, []);

  // 401 时自动退出登录态
  useEffect(() => {
    setUnauthorizedHandler(() => {
      AsyncStorage.setItem(STORAGE_LOGGED_IN, '0').catch(() => undefined);
      setAuthenticated(false);
      setUser(null);
      setAppleSession(false);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // 自动签到：当前账号登录成功后静默执行一次（幂等——后端每天限一次，先查今日已签到则跳过）。
  // 失败静默，下次打开 App 重新登录时再试，不打断用户操作。
  useEffect(() => {
    if (!authenticated) return;
    let cancelled = false;
    (async () => {
      try {
        const checked = await getCheckinStatus();
        if (cancelled || checked) return;
        const token = await obtainCaptchaToken(baseUrl);
        if (cancelled) return;
        await submitCheckin(token);
      } catch {
        // 静默失败：已签到 / 网络异常等，下次再试
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [authenticated, baseUrl]);

  // 保险库解锁后：VaultProvider 已把合并的账号回写到明文存储，重新加载以刷新界面，
  // 并让 loadSavedAccounts 把最新账号同步进保险库加密存储。
  useEffect(() => {
    if (vault.status === 'unlocked') void loadSavedAccounts();
  }, [vault.status, loadSavedAccounts]);

  // 启动恢复：读取 baseUrl / 自动填充信息，并尝试用现有 Cookie 验证会话
  useEffect(() => {
    (async () => {
      try {
        const [storedBase, storedBasic, storedEmail, storedPassword, storedPhone, loggedIn, storedApple] = await Promise.all([
          AsyncStorage.getItem(STORAGE_BASE_URL),
          AsyncStorage.getItem(STORAGE_BASIC_AUTH),
          AsyncStorage.getItem(STORAGE_EMAIL),
          AsyncStorage.getItem(STORAGE_PASSWORD),
          AsyncStorage.getItem(STORAGE_BAIZHI_PHONE),
          AsyncStorage.getItem(STORAGE_LOGGED_IN),
          AsyncStorage.getItem(STORAGE_APPLE_LOGIN),
        ]);
        const url = storedBase || DEFAULT_BASE_URL;
        setBaseUrl(url);
        setBaseUrlState(url);
        setBasicAuth(storedBasic || '');
        setBasicAuthState(storedBasic || '');
        if (storedEmail) setSavedEmail(storedEmail);
        if (storedPassword) setSavedPassword(storedPassword);
        if (storedPhone) setSavedPhone(storedPhone);

        if (loggedIn === '1') {
          try {
            const u = await getUserStatus();
            if (hasUserIdentity(u)) {
              setUser(u);
              setAppleSession(storedApple === '1');
              setAuthenticated(true);
            }
          } catch {
            // 会话失效，保持未登录
          }
        }
        await loadSavedAccounts();
      } finally {
        setReady(true);
      }
    })();
  }, [loadSavedAccounts]);

  const refreshUser = useCallback(async () => {
    const u = await getUserStatus();
    if (hasUserIdentity(u)) {
      setUser(u);
      setAuthenticated(true);
    }
    return u;
  }, []);

  const login = useCallback(
    async (email: string, password: string, targetBaseUrl?: string) => {
      const cleanEmail = email.trim();
      const captchaToken = await obtainCaptchaToken(targetBaseUrl || baseUrl);
      await apiLogin(cleanEmail, password, captchaToken);
      let u: UserStatus = {};
      try {
        u = await getUserStatus();
      } catch {
        /* 忽略，仍视为已登录 */
      }
      await AsyncStorage.multiSet([
        [STORAGE_LOGGED_IN, '1'],
        [STORAGE_APPLE_LOGIN, '0'],
        [STORAGE_EMAIL, cleanEmail],
        [STORAGE_PASSWORD, password],
      ]);
      setSavedEmail(cleanEmail);
      setSavedPassword(password);
      setUser(u);
      setAppleSession(false);
      setAuthenticated(true);
      const acc = await saveAccount({
        email: cleanEmail,
        password,
        loginMethod: 'password',
        baseUrl: targetBaseUrl || baseUrl,
        name: u.name || u.username || cleanEmail,
        avatarUrl: u.avatar_url || u.avatar,
      });
      setActiveAccountId(acc.id);
      await loadSavedAccounts();
    },
    [baseUrl, loadSavedAccounts],
  );

  // Sign in with Apple：原生授权拿到 identity_token 后交给后端建会话（写 Cookie），
  // 之后与密码登录共用同一套会话机制。不保存表单自动填充凭据。
  const loginWithApple = useCallback(
    async (params: { identity_token: string; authorization_code?: string; full_name?: string }) => {
      const resp = await apiAppleLogin(params);
      await AsyncStorage.multiSet([
        [STORAGE_LOGGED_IN, '1'],
        [STORAGE_APPLE_LOGIN, '1'],
      ]);
      const u = resp.data ?? {};
      setUser(u);
      setAppleSession(true);
      setAuthenticated(true);
      if (u.name || params.full_name) {
        const acc = await saveAccount({
          loginMethod: 'apple',
          name: u.name || params.full_name,
          avatarUrl: u.avatar_url || u.avatar,
        });
        setActiveAccountId(acc.id);
        await loadSavedAccounts();
      }
    },
    [loadSavedAccounts],
  );

  const startDouyinAppBaizhiLogin = useCallback(async (code: string) => {
    await apiLoginBaizhiDouyinApp(code.trim());
  }, []);

  const prepareAlipayAppBaizhiLogin = useCallback(async () => {
    return apiPrepareBaizhiAlipayAppLogin();
  }, []);

  const startAlipayAppBaizhiLogin = useCallback(async (code: string, requestId: string) => {
    return apiLoginBaizhiAlipayApp(code.trim(), requestId.trim());
  }, []);

  const sendBaizhiPhoneCode = useCallback(async (phone: string, oauthToken?: string) => {
    await apiSendBaizhiPhoneCode(phone.trim(), oauthToken?.trim());
  }, []);

  const completeBaizhiOAuthPhoneLogin = useCallback(async (token: string, phone: string, code: string) => {
    await apiCompleteBaizhiOAuthPhoneLogin(token.trim(), phone.trim(), code.trim());
  }, []);

  const startBaizhiPhoneLogin = useCallback(
    async (phone: string, code: string) => {
      const cleanPhone = phone.trim();
      await apiLoginBaizhiPhone(cleanPhone, code.trim());
    },
    [],
  );

  const finishBaizhiOAuthLogin = useCallback(
    async (_targetBaseUrl?: string, phoneToSave?: string) => {
      let u: UserStatus | null = null;
      let lastError: unknown;
      for (let i = 0; i < 4; i += 1) {
        try {
          const status = await getUserStatus();
          if (hasUserIdentity(status)) {
            u = status;
            break;
          }
        } catch (e) {
          lastError = e;
        }
        await sleep(250 + i * 250);
      }
      if (!u) {
        if (lastError) throw lastError;
        throw new Error('登录未完成');
      }
      const pairs: [string, string][] = [
        [STORAGE_LOGGED_IN, '1'],
        [STORAGE_APPLE_LOGIN, '0'],
      ];
      if (phoneToSave) pairs.push([STORAGE_BAIZHI_PHONE, phoneToSave]);
      await AsyncStorage.multiSet(pairs);
      if (phoneToSave) setSavedPhone(phoneToSave);
      setUser(u);
      setAppleSession(false);
      setAuthenticated(true);
      if (phoneToSave) {
        const loginMethod: SavedAccount['loginMethod'] = 'phone';
        const acc = await saveAccount({
          phone: phoneToSave,
          loginMethod,
          baseUrl: _targetBaseUrl || baseUrl,
          name: u.name || u.username || phoneToSave,
          avatarUrl: u.avatar_url || u.avatar,
        });
        setActiveAccountId(acc.id);
        await loadSavedAccounts();
      }
    },
    [baseUrl, loadSavedAccounts],
  );

  // 注销账号：后端删除成功后，账号已不存在——清掉保存的自动填充凭据，
  // 其余登录态清理复用 doLogout（保持与退出登录完全一致的清场顺序）。
  const deleteAccount = useCallback(async () => {
    await apiDeleteAccount();
    // 删除已成功，之后的本地清理失败不能再抛给调用方（否则会误报“注销失败”，
    // 而账号其实已经删了）；兜底保证内存登录态一定被清掉。
    try {
      setSavedEmail('');
      setSavedPassword('');
      await AsyncStorage.multiSet([
        [STORAGE_EMAIL, ''],
        [STORAGE_PASSWORD, ''],
      ]);
      await doLogout();
    } catch {
      setAuthenticated(false);
      setUser(null);
    }
  }, [doLogout]);

  const handleSwitchAccount = useCallback(
    async (account: SavedAccount) => {
      if (authenticated) {
        setAuthenticated(false);
        setUser(null);
        await Promise.all([
          clearCurrentLoginState(),
          apiLogout().catch(() => undefined),
        ]);
      }
      const targetBaseUrl = account.baseUrl || DEFAULT_BASE_URL;
      setBaseUrl(targetBaseUrl);
      setBaseUrlState(targetBaseUrl);
      if (account.loginMethod === 'password' && account.email && account.password) {
        const captchaToken = await obtainCaptchaToken(targetBaseUrl);
        await apiLogin(account.email, account.password, captchaToken);
        let u: UserStatus = {};
        try { u = await getUserStatus(); } catch { /* ignore */ }
        await AsyncStorage.multiSet([
          [STORAGE_LOGGED_IN, '1'],
          [STORAGE_APPLE_LOGIN, '0'],
          [STORAGE_EMAIL, account.email],
          [STORAGE_PASSWORD, account.password],
        ]);
        setSavedEmail(account.email);
        setSavedPassword(account.password);
        setUser(u);
        setAppleSession(false);
        setAuthenticated(true);
        await updateAccountMeta(account.id, u.name || u.username || account.email, u.avatar_url || u.avatar);
      }
      setActiveAccountId(account.id);
      // 持久化当前账号 id：loadSavedAccounts 会从 AsyncStorage 读 activeAccountId 并覆盖
      // state，若不先写入，切换后 activeAccountId 会被还原成旧账号，导致退出/切走时
      // persistCurrentUsage 把额度与签到记录记到旧账号名下。
      await setStoredActiveAccountId(account.id);
      await loadSavedAccounts();
    },
    [authenticated, loadSavedAccounts],
  );

  const handleRemoveSavedAccount = useCallback(
    async (id: string) => {
      await removeAccount(id);
      await loadSavedAccounts();
    },
    [loadSavedAccounts],
  );
  const updateBaseUrl = useCallback(async (url: string) => {
    const clean = url.replace(/\/+$/, '');
    setBaseUrl(clean);
    setBaseUrlState(clean);
    await AsyncStorage.setItem(STORAGE_BASE_URL, clean);
  }, []);

  const updateBasicAuth = useCallback(async (v: string) => {
    const clean = (v || '').trim();
    setBasicAuth(clean);
    setBasicAuthState(clean);
    await AsyncStorage.setItem(STORAGE_BASIC_AUTH, clean);
  }, []);

  const value = useMemo<AuthState>(
    () => ({
      ready,
      authenticated,
      appleSession,
      user,
      baseUrl,
      basicAuth,
      savedEmail,
      savedPassword,
      savedPhone,
      savedAccounts,
      activeAccountId,
      refreshUser,
      login,
      loginWithApple,
      prepareAlipayAppBaizhiLogin,
      startAlipayAppBaizhiLogin,
      startDouyinAppBaizhiLogin,
      sendBaizhiPhoneCode,
      completeBaizhiOAuthPhoneLogin,
      startBaizhiPhoneLogin,
      finishBaizhiOAuthLogin,
      logout: doLogout,
      deleteAccount,
      updateBaseUrl,
      updateBasicAuth,
      refreshSavedAccounts: loadSavedAccounts,
      switchAccount: handleSwitchAccount,
      removeSavedAccount: handleRemoveSavedAccount,
    }),
    [ready, authenticated, appleSession, user, baseUrl, basicAuth, savedEmail, savedPassword, savedPhone, savedAccounts, activeAccountId, refreshUser, login, loginWithApple, prepareAlipayAppBaizhiLogin, startAlipayAppBaizhiLogin, startDouyinAppBaizhiLogin, sendBaizhiPhoneCode, completeBaizhiOAuthPhoneLogin, startBaizhiPhoneLogin, finishBaizhiOAuthLogin, doLogout, deleteAccount, updateBaseUrl, updateBasicAuth, loadSavedAccounts, handleSwitchAccount, handleRemoveSavedAccount],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth 必须在 AuthProvider 内使用');
  return ctx;
}
