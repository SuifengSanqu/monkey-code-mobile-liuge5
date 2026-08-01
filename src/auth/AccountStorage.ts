import AsyncStorage from '@react-native-async-storage/async-storage';

const STORAGE_ACCOUNTS = 'mc.accounts';
const STORAGE_ACTIVE_ACCOUNT_ID = 'mc.activeAccountId';
const STORAGE_LOGGED_IN = 'mc.loggedIn';
const STORAGE_APPLE_LOGIN = 'mc.appleLogin';
const STORAGE_EMAIL = 'mc.email';
const STORAGE_PASSWORD = 'mc.pw';
const STORAGE_BAIZHI_PHONE = 'mc.baizhiPhone';

export type LoginMethod = 'password' | 'apple' | 'phone' | 'alipay' | 'douyin' | 'github';
export interface SavedAccount {
  id: string;
  email?: string;
  password?: string;
  phone?: string;
  loginMethod: LoginMethod;
  baseUrl?: string;
  name?: string;
  avatarUrl?: string;
  savedAt: number;
}

function makeId(): string {
  return `acct_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
}

async function readAccounts(): Promise<SavedAccount[]> {
  const raw = await AsyncStorage.getItem(STORAGE_ACCOUNTS);
  if (!raw) return [];
  try {
    return JSON.parse(raw) as SavedAccount[];
  } catch {
    return [];
  }
}

async function writeAccounts(list: SavedAccount[]): Promise<void> {
  const trimmed = list.slice(0, 10);
  await AsyncStorage.setItem(STORAGE_ACCOUNTS, JSON.stringify(trimmed));
}

export async function getSavedAccounts(): Promise<SavedAccount[]> {
  return readAccounts();
}

/** 整表替换（保险库解锁 / 云端恢复后用合并结果回写本地工作副本）。 */
export async function replaceSavedAccounts(accounts: SavedAccount[]): Promise<void> {
  await writeAccounts(accounts);
}

export async function getActiveAccountId(): Promise<string | null> {
  return AsyncStorage.getItem(STORAGE_ACTIVE_ACCOUNT_ID);
}

export async function setActiveAccountId(id: string): Promise<void> {
  await AsyncStorage.setItem(STORAGE_ACTIVE_ACCOUNT_ID, id);
}

export async function clearActiveAccountId(): Promise<void> {
  await AsyncStorage.removeItem(STORAGE_ACTIVE_ACCOUNT_ID);
}

export async function saveAccount(account: Omit<SavedAccount, 'id' | 'savedAt'>): Promise<SavedAccount> {
  const list = await readAccounts();
  const existing = findExistingAccount(list, account);
  if (existing) {
    existing.email = account.email ?? existing.email;
    existing.password = account.password ?? existing.password;
    existing.phone = account.phone ?? existing.phone;
    existing.name = account.name ?? existing.name;
    existing.avatarUrl = account.avatarUrl ?? existing.avatarUrl;
    existing.baseUrl = account.baseUrl ?? existing.baseUrl;
    existing.savedAt = Date.now();
    await writeAccounts(list);
    await setActiveAccountId(existing.id);
    return existing;
  }
  const entry: SavedAccount = {
    ...account,
    id: makeId(),
    savedAt: Date.now(),
  };
  list.unshift(entry);
  await writeAccounts(list);
  await setActiveAccountId(entry.id);
  return entry;
}

function findExistingAccount(list: SavedAccount[], account: Omit<SavedAccount, 'id' | 'savedAt'>): SavedAccount | undefined {
  return list.find((a) => {
    if (account.email && a.email === account.email && a.loginMethod === account.loginMethod) return true;
    if (account.phone && a.phone === account.phone && a.loginMethod === account.loginMethod) return true;
    return false;
  });
}

export async function updateAccountMeta(id: string, name: string, avatarUrl?: string): Promise<void> {
  const list = await readAccounts();
  const idx = list.findIndex((a) => a.id === id);
  if (idx < 0) return;
  list[idx].name = name;
  if (avatarUrl) list[idx].avatarUrl = avatarUrl;
  list[idx].savedAt = Date.now();
  await writeAccounts(list);
}

export async function removeAccount(id: string): Promise<void> {
  let list = await readAccounts();
  list = list.filter((a) => a.id !== id);
  await writeAccounts(list);
  const activeId = await getActiveAccountId();
  if (activeId === id) {
    await clearActiveAccountId();
  }
}

export async function clearCurrentLoginState(): Promise<void> {
  await AsyncStorage.multiSet([
    [STORAGE_LOGGED_IN, '0'],
    [STORAGE_APPLE_LOGIN, '0'],
  ]);
}

export const AccountStorageKeys = {
  STORAGE_LOGGED_IN,
  STORAGE_APPLE_LOGIN,
  STORAGE_EMAIL,
  STORAGE_PASSWORD,
  STORAGE_BAIZHI_PHONE,
} as const;
