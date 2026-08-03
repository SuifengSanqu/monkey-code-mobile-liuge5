/**
 * 账号当日额度/签到记录（本地、按天）。
 *
 * 背景：平台免费额度按天重置，当天没登录过的账号额度必然满额，无需联网查询。
 * 这里只在「退出/切换账号」时把当前账号当天的剩余额度与签到状态记到本地，
 * 账号列表直接读记录展示；跨天后记录自动失效（视为今日未使用/满额）。
 */
import AsyncStorage from '@react-native-async-storage/async-storage';

const STORAGE_KEY = 'mc.accountUsage';

export interface AccountUsage {
  /** 记录所属日期 YYYY-MM-DD；与今天不符视为过期（今日未使用）。 */
  date: string;
  wallet?: { balance?: number; daily_token_balance?: number; daily_token_limit?: number };
  checkedIn?: boolean;
  updatedAt: number;
}

export function todayKey(d = new Date()): string {
  const m = `${d.getMonth() + 1}`.padStart(2, '0');
  const day = `${d.getDate()}`.padStart(2, '0');
  return `${d.getFullYear()}-${m}-${day}`;
}

async function readAll(): Promise<Record<string, AccountUsage>> {
  const raw = await AsyncStorage.getItem(STORAGE_KEY);
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, AccountUsage>;
  } catch {
    return {};
  }
}

async function writeAll(map: Record<string, AccountUsage>): Promise<void> {
  await AsyncStorage.setItem(STORAGE_KEY, JSON.stringify(map));
}

export async function getAccountUsages(): Promise<Record<string, AccountUsage>> {
  return readAll();
}

export async function saveAccountUsage(accountId: string, usage: Omit<AccountUsage, 'date' | 'updatedAt'>): Promise<void> {
  const all = await readAll();
  all[accountId] = { ...usage, date: todayKey(), updatedAt: Date.now() };
  await writeAll(all);
}

export async function clearAccountUsage(accountId: string): Promise<void> {
  const all = await readAll();
  if (!(accountId in all)) return;
  delete all[accountId];
  await writeAll(all);
}
