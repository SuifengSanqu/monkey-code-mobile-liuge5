/**
 * 批量查询各已保存账号的剩余额度与签到状态。
 *
 * 平台的钱包/签到接口都依赖当前 Cookie 会话，一次只能查登录中的账号。这里对每个
 * 留有邮箱+密码的账号临时登录查询再退出，最后恢复原账号登录。仅供用户手动触发
 * （刷新按钮），避免频繁切换登录触发平台风控。手机号/第三方登录账号无密码，
 * 无法后台代查，标记为 skipped。
 */
import { getCheckinStatus, getWallet, login as apiLogin, logout as apiLogout, setBaseUrl } from '@/api/client';
import { obtainCaptchaToken } from '@/api/captcha';
import type { Wallet } from '@/api/types';
import type { SavedAccount } from './AccountStorage';

export interface AccountStatus {
  accountId: string;
  label: string;
  /** status = 'ok' 时有效 */
  wallet?: Wallet | null;
  checkedIn?: boolean;
  status: 'ok' | 'skipped' | 'error';
  error?: string;
}

function loginable(a: SavedAccount): a is SavedAccount & { email: string; password: string } {
  return a.loginMethod === 'password' && !!a.email && !!a.password;
}

async function queryOne(a: SavedAccount): Promise<AccountStatus> {
  const label = a.name || a.email || a.phone || '';
  try {
    const target = a.baseUrl || '';
    if (target) setBaseUrl(target);
    const captchaToken = await obtainCaptchaToken(target);
    await apiLogin(a.email!, a.password!, captchaToken);
    const [wallet, checkedIn] = await Promise.all([
      getWallet().catch(() => null),
      getCheckinStatus().catch(() => false),
    ]);
    return { accountId: a.id, label, wallet, checkedIn, status: 'ok' };
  } catch (e) {
    return { accountId: a.id, label, status: 'error', error: e instanceof Error ? e.message : '查询失败' };
  } finally {
    await apiLogout().catch(() => undefined);
  }
}

/**
 * 逐账号静默登录查询额度/签到，最后恢复 active 账号登录态。
 * @returns 各账号查询结果（key 为账号 id）。整体失败（含恢复当前账号登录失败）时抛错，
 *          调用方应提示用户重新登录。
 */
export async function refreshAccountStatuses(
  accounts: SavedAccount[],
  activeAccountId: string | null,
  baseUrl: string,
): Promise<Record<string, AccountStatus>> {
  const results: Record<string, AccountStatus> = {};
  for (const a of accounts) {
    if (!loginable(a)) {
      results[a.id] = { accountId: a.id, label: a.name || a.email || a.phone || '', status: 'skipped' };
    }
  }
  for (const a of accounts.filter(loginable)) {
    results[a.id] = await queryOne(a);
  }
  const active = accounts.find((a) => a.id === activeAccountId) ?? accounts[0];
  if (active && loginable(active)) {
    try {
      const target = active.baseUrl || baseUrl;
      setBaseUrl(target);
      const captchaToken = await obtainCaptchaToken(target);
      await apiLogin(active.email, active.password, captchaToken);
    } catch (e) {
      throw e instanceof Error ? e : new Error('恢复当前账号登录失败');
    }
  }
  return results;
}
