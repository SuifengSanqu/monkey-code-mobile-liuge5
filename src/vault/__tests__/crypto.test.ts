import { decryptString, deriveLegacySyncKey, deriveSyncKey, encryptString, makeVerifier, verifyMasterPassword } from '@/vault/crypto';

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
});
