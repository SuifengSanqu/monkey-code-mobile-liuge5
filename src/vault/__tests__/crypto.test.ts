import { decryptString, deriveSyncId, encryptString, makeVerifier, verifyMasterPassword } from '@/vault/crypto';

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

  it('同步标识对同密码稳定、不同密码不同', async () => {
    const id1 = await deriveSyncId('same');
    const id2 = await deriveSyncId('same');
    const id3 = await deriveSyncId('other');
    expect(id1).toBe(id2);
    expect(id1).not.toBe(id3);
  });
});
