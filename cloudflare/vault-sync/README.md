# MonkeyCode Vault Sync Worker

MonkeyCode 移动端「安全存储」功能的云同步后端（Cloudflare Workers + KV），位于本仓库 `cloudflare/vault-sync/` 子目录。与移动端共享同一仓库，便于前后端同步演进。

## 职责

为移动端安全存储提供云端密文存取。移动端用主密码派生密钥（PBKDF2-SHA256 + AES-256-GCM）加密后上传，本服务只存密文、不接触明文、无任何解密能力。云端槽位 key 由「同步身份（账号邮箱）」派生，与主密码解耦：换主密码只重加密、槽位不变，同一账号跨设备用相同主密码即可互通。

## 接口契约（移动端 `src/vault/sync.ts` 依赖此契约）

| 方法   | 路径            | 说明                                                              | 鉴权 |
|--------|-----------------|-------------------------------------------------------------------|------|
| GET    | `/sync?key=`    | 拉取密文（key 为移动端同步身份——账号邮箱派生的 syncKey，无钥不可解）   | 无   |
| PUT    | `/sync?key=`    | 上传 `{ data }`，data ≤ 1MB；key 从 URL 参数取（与 GET/DELETE 一致）  | Bearer SYNC_TOKEN |
| DELETE | `/sync?key=`    | 清空密文                                                          | Bearer SYNC_TOKEN |
| OPTIONS| *               | CORS 预检                                                         | 无   |

响应统一为 `{ ok, data?, error? }`。

## 部署

1. 创建 KV namespace：`npx wrangler kv namespace create monkeycode-vault-kv`
2. 把输出的 namespace id 填入 `wrangler.toml` 的 `[[kv_namespaces]]`
3. 配置写鉴权 token（随机生成，勿提交）：`npx wrangler secret put SYNC_TOKEN`
4. 部署：`npx wrangler deploy`

部署完成后得到 Worker 地址（形如 `https://monkeycode-vault-sync.xxx.workers.dev`），把地址和 SYNC_TOKEN 填进 App「安全存储 → 云同步」。

## 与移动端的连接方式

- **松耦合**：移动端只通过上面的 HTTP 契约访问 Worker；Worker URL 与 SYNC_TOKEN 由用户在 App 内填写，不在代码中硬编码
- **数据格式**：`data` 字段是移动端 `src/vault/crypto.ts` 输出的 `EncryptedPayload` JSON（v1 格式），Worker 原样存取
- **未来更新建议**：
  - 只改 Worker 内部逻辑（限流、加监控），移动端无需改动
  - 新增接口时保持现有 GET/PUT/DELETE 契约向后兼容，移动端 `src/vault/sync.ts` 增量适配
  - 密文格式演进需升级 `EncryptedPayload.v` 版本号，保证新旧客户端互不干扰
