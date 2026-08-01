/**
 * MonkeyCode 移动端「安全存储」云同步 Worker。
 *
 * 部署前置：
 * 1. 创建 KV namespace（控制台 Workers → KV → Create a namespace），例如 `monkeycode-vault-kv`
 * 2. wrangler.toml 中绑定 KV：
 *      [[kv_namespaces]]
 *      binding = "SYNC_KV"
 *      id = "<你的 namespace id>"
 * 3. 生成一个随机 Token（写鉴权），配置为 secret：
 *      npx wrangler secret put SYNC_TOKEN
 *    （也可在 wrangler.toml 写 [vars] SYNC_TOKEN = "..."，建议用 secret）
 *
 * 接口：
 *   GET    /sync?key=<syncKey>                      拉取密文（带 Bearer token 更安全）
 *   PUT    /sync  { key, data }  + Bearer token    上传密文
 *   DELETE /sync?key=<syncKey>  + Bearer token       清空密文
 *
 * 安全说明：
 * - 存储的 data 是移动端 AES-256-GCM 加密后的密文，本服务不接触明文。
 * - syncKey 由移动端「同步身份（账号邮箱）」派生（256-bit），与主密码解耦；
 *   PUT/DELETE 还需匹配 SYNC_TOKEN。
 * - GET 允许带 token：未带时仅靠 syncKey 保密（密文本身无钥不可解）。
 */

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

const MAX_DATA_BYTES = 1024 * 1024; // 1MB

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/+/, '');

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    if (path !== 'sync') return json({ ok: false, error: 'not found' }, 404);

    const key = url.searchParams.get('key');
    if (!key || key.length > 200) return json({ ok: false, error: 'bad key' }, 400);

    const kv = env.SYNC_KV;
    if (!kv) return json({ ok: false, error: 'kv namespace not configured' }, 500);

    const vaultKey = `vault:${key}`;

    if (request.method === 'GET') {
      const data = await kv.get(vaultKey);
      return json({ ok: true, data });
    }

    // 写操作统一校验 Bearer token
    const auth = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (!env.SYNC_TOKEN) return json({ ok: false, error: 'server not configured' }, 500);
    if (auth !== env.SYNC_TOKEN) return json({ ok: false, error: 'unauthorized' }, 401);

    if (request.method === 'PUT') {
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: 'bad body' }, 400); }
      const data = body && typeof body.data === 'string' ? body.data : null;
      if (!data || data.length < 8) return json({ ok: false, error: 'bad data' }, 400);
      const bytes = new TextEncoder().encode(data).length;
      if (bytes > MAX_DATA_BYTES) return json({ ok: false, error: 'data too large' }, 413);
      const opts = {};
      if (env.VAULT_TTL) opts.expirationTtl = Number(env.VAULT_TTL);
      await kv.put(vaultKey, data, opts);
      return json({ ok: true });
    }

    if (request.method === 'DELETE') {
      await kv.delete(vaultKey);
      return json({ ok: true });
    }

    return json({ ok: false, error: 'method not allowed' }, 405);
  },
};
