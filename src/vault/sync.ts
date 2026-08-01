/**
 * 云同步客户端：对接 Cloudflare Workers。
 *
 * GET  /sync?key=<syncKey>                    → 取回密文（null=云端还没有）
 * PUT  /sync?key=<syncKey> { data } + Bearer  → 上传密文（key 从 URL 取，同 GET/DELETE）
 * DEL  /sync?key=<syncKey>  + Bearer token    → 清空
 *
 * syncKey 由移动端「同步身份（账号邮箱）」派生（256-bit），与主密码解耦。
 */
const TIMEOUT_MS = 15000;

export class SyncError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SyncError';
  }
}

function withTimeout<T>(p: Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new SyncError('连接同步服务超时')), TIMEOUT_MS);
    p.then((v) => { clearTimeout(timer); resolve(v); }, (e) => { clearTimeout(timer); reject(e); });
  });
}

function normalizeUrl(url: string): string {
  return url.trim().replace(/\/+$/, '');
}

async function check(resp: Response): Promise<{ ok: boolean; data?: string | null; error?: string }> {
  let body: { ok?: boolean; data?: string | null; error?: string } | null = null;
  try { body = await resp.json(); } catch { /* 非 JSON */ }
  if (!resp.ok) {
    throw new SyncError(body?.error || `同步服务错误（HTTP ${resp.status}）`);
  }
  return { ok: !!body?.ok, data: body?.data ?? null, error: body?.error };
}

/** 从云端拉取密文；云端无数据返回 null。token 非空时校验写鉴权（防枚举）。 */
export async function fetchSyncData(baseUrl: string, syncKey: string, token?: string): Promise<string | null> {
  const url = normalizeUrl(baseUrl);
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const target = `${url}/sync?key=${encodeURIComponent(syncKey)}`;
  let resp: Response;
  try {
    resp = await withTimeout(fetch(target, { method: 'GET', headers }));
  } catch (e) {
    if (e instanceof SyncError) throw e;
    throw new SyncError('无法连接同步服务，请检查网络');
  }
  const r = await check(resp);
  return r.data ?? null;
}

/** 上传密文到云端。 */
export async function pushSyncData(baseUrl: string, syncKey: string, data: string, token: string): Promise<void> {
  const url = normalizeUrl(baseUrl);
  let resp: Response;
  try {
    resp = await withTimeout(
      fetch(`${url}/sync?key=${encodeURIComponent(syncKey)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ data }),
      }),
    );
  } catch (e) {
    if (e instanceof SyncError) throw e;
    throw new SyncError('无法连接同步服务，请检查网络');
  }
  await check(resp);
}

/** 清空云端密文。 */
export async function deleteSyncData(baseUrl: string, syncKey: string, token: string): Promise<void> {
  const url = normalizeUrl(baseUrl);
  let resp: Response;
  try {
    resp = await withTimeout(
      fetch(`${url}/sync?key=${encodeURIComponent(syncKey)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
  } catch (e) {
    if (e instanceof SyncError) throw e;
    throw new SyncError('无法连接同步服务，请检查网络');
  }
  await check(resp);
}
