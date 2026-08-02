import { bytesEqual, decryptString, decryptWithKey, deriveKey, deriveKeyFromVerifier, deriveLegacySyncKey, deriveSyncKey, deriveVaultKey, encryptString, encryptWithKey, makeVerifier, utf8Decode, utf8Encode, verifyMasterPassword } from '@/vault/crypto';

const LOW_ITER = 1000;

describe('vault crypto', () => {
  it('往返加解密一致', async () => {
    const payload = JSON.stringify({ accounts: [{ id: 'a1', loginMethod: 'password', email: 'x@y.z', savedAt: 1 }], credentials: [] });
    const cipher = await encryptString(payload, 'master-pw-123', LOW_ITER);
    const plain = await decryptString(cipher, 'master-pw-123');
    expect(plain).toBe(payload);
  });

  it('错误主密码解密失败', async () => {
    const cipher = await encryptString('secret', 'correct', LOW_ITER);
    await expect(decryptString(cipher, 'wrong')).rejects.toThrow();
  });

  it('密文被篡改后解密失败', async () => {
    const cipher = await encryptString('secret', 'correct', LOW_ITER);
    const parsed = JSON.parse(cipher);
    parsed.iv = parsed.iv.replace(/^./, parsed.iv[0] === 'A' ? 'B' : 'A');
    await expect(decryptString(JSON.stringify(parsed), 'correct')).rejects.toThrow();
  });

  it('verifier 校验正确密码通过、错误密码不通过', async () => {
    const verifier = await makeVerifier('my-pass', LOW_ITER);
    expect(await verifyMasterPassword('my-pass', verifier, LOW_ITER)).toBe(true);
    expect(await verifyMasterPassword('my-pass-x', verifier, LOW_ITER)).toBe(false);
  });

  it('verifier 派生密钥确定性：同一密码+verifier 恒得同一密钥', async () => {
    const verifier = await makeVerifier('my-pass', LOW_ITER);
    const k1 = await deriveKeyFromVerifier('my-pass', verifier, LOW_ITER);
    const k2 = await deriveKeyFromVerifier('my-pass', verifier, LOW_ITER);
    expect(bytesEqual(k1, k2)).toBe(true);
  });

  it('deriveVaultKey 跨设备确定性：同一主密码恒得同一密钥，与 verifier 无关', async () => {
    const v1 = await makeVerifier('my-pass', LOW_ITER);
    const v2 = await makeVerifier('my-pass', LOW_ITER);
    const k1 = await deriveVaultKey('my-pass', LOW_ITER);
    const k2 = await deriveVaultKey('my-pass', LOW_ITER);
    expect(bytesEqual(k1, k2)).toBe(true);
    const kFromV1 = await deriveKeyFromVerifier('my-pass', v1, LOW_ITER);
    const kFromV2 = await deriveKeyFromVerifier('my-pass', v2, LOW_ITER);
    expect(bytesEqual(kFromV1, kFromV2)).toBe(false);
    expect(bytesEqual(k1, kFromV1)).toBe(false);
  });

  it('deriveVaultKey 加密的数据可用同一主密码跨设备解开', async () => {
    const k1 = await deriveVaultKey('my-pass', LOW_ITER);
    const k2 = await deriveVaultKey('my-pass', LOW_ITER);
    const payload = JSON.stringify({ accounts: [{ id: 'a1', email: 'x@y.z', savedAt: 1 }], credentials: [] });
    const cipher = await encryptWithKey(payload, k1);
    const plain = await decryptWithKey(cipher, k2);
    expect(plain).toBe(payload);
  });

  it('verifier 派生密钥能解密其加密的数据', async () => {
    const verifier = await makeVerifier('my-pass', LOW_ITER);
    const key = await deriveKeyFromVerifier('my-pass', verifier, LOW_ITER);
    const cipher = await encryptWithKey('你好 world 🎉 中文测试', key);
    const plain = await decryptWithKey(cipher, key);
    expect(plain).toBe('你好 world 🎉 中文测试');
  });

  it('云端槽位 key 对同账号稳定、不同账号不同', async () => {
    const id1 = await deriveSyncKey('a@x.y');
    const id2 = await deriveSyncKey('a@x.y');
    const id3 = await deriveSyncKey('b@x.y');
    expect(id1).toBe(id2);
    expect(id1).not.toBe(id3);
  });

  it('槽位 key 与主密码解耦，旧版 key 用于迁移且与新 key 不同', async () => {
    const accKey = await deriveSyncKey('a@x.y');
    const legacy = await deriveLegacySyncKey('master-pw');
    expect(accKey).toMatch(/^acc_v1_/);
    expect(legacy).toMatch(/^v1_/);
    expect(accKey).not.toBe(legacy);
  });

  it('UTF-8 编码对中文/数字/emoji 无损往返', () => {
    const samples = ['张三', 'abc123', 'Monkey123', '中文abc123', '😀🚀', 'Alice_王小明_42'];
    for (const s of samples) {
      const bytes = utf8Encode(s);
      expect(utf8Decode(bytes)).toBe(s);
    }
  });

  it('v2 加密后中文用户名往返一致（旧版会乱码）', async () => {
    const payload = JSON.stringify({ accounts: [{ id: 'a1', loginMethod: 'password', email: 'x@y.z', name: '张三abc123😀', savedAt: 1 }], credentials: [] });
    const cipher = await encryptString(payload, 'master-pw-123', LOW_ITER);
    expect(cipher).toContain('"v":2');
    const plain = await decryptString(cipher, 'master-pw-123');
    expect(plain).toBe(payload);
  });

  it('v1 密文（旧 charCodeAt 编码）仍可被读取', async () => {
    // 模拟旧版 v1 加密：ASCII 内容走 charCodeAt 与 UTF-8 完全一致
    const asciiPayload = JSON.stringify({ accounts: [{ id: 'a1', email: 'x@y.z', name: 'abc123', savedAt: 1 }], credentials: [] });
    const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const key = await deriveKey('master-pw-123', salt, LOW_ITER);
    const v1Cipher = await encryptWithKey(asciiPayload, key, salt, LOW_ITER, 1);
    expect(v1Cipher).toContain('"v":1');
    const plain = await decryptWithKey(v1Cipher, key);
    expect(plain).toBe(asciiPayload);
  });

  it('持久化密钥可直接加解密（免主密码路径）', async () => {
    const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const key = await deriveKey('master-pw-123', salt, LOW_ITER);
    const payload = '你好 world 🎉 中文测试';
    const cipher = await encryptWithKey(payload, key);
    const plain = await decryptWithKey(cipher, key);
    expect(plain).toBe(payload);
  });
});
