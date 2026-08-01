import type { SavedAccount } from '@/auth/AccountStorage';
import { mergeAccounts, mergeCredentials, mergeVaultData, type VaultCredential } from '@/vault/store';

function acct(id: string, email: string, savedAt: number): SavedAccount {
  return { id, email, loginMethod: 'password', savedAt };
}

describe('mergeAccounts', () => {
  it('本地优先、云端补充、按时间排序', () => {
    const local = [acct('a', 'a@x.y', 100), acct('b', 'b@x.y', 200)];
    const cloud = [acct('b', 'b@x.y', 200), acct('c', 'c@x.y', 300)];
    const merged = mergeAccounts(local, cloud);
    expect(merged.map((a) => a.id)).toEqual(['c', 'b', 'a']);
  });

  it('同 id 云端更新时以更新时间为准覆盖', () => {
    const local = [acct('a', 'a@x.y', 100)];
    const cloud = [{ ...acct('a', 'a@x.y', 500), name: 'new-name' }];
    const merged = mergeAccounts(local, cloud);
    expect(merged).toHaveLength(1);
    expect(merged[0].name).toBe('new-name');
    expect(merged[0].savedAt).toBe(500);
  });

  it('截断到 10 条', () => {
    const local = Array.from({ length: 12 }, (_, i) => acct(`a${i}`, `u${i}@x.y`, i));
    const merged = mergeAccounts(local, []);
    expect(merged).toHaveLength(10);
  });
});

describe('mergeCredentials', () => {
  function cred(id: string, platform: string, updatedAt: number): VaultCredential {
    return { id, platform, token: `tk-${id}`, createdAt: 0, updatedAt };
  }

  it('按 id 去重，updatedAt 新者优先', () => {
    const local = [cred('c1', 'A', 100), cred('c2', 'B', 200)];
    const cloud = [cred('c2', 'B2', 300), cred('c3', 'C', 400)];
    const merged = mergeCredentials(local, cloud);
    expect(merged.map((c) => c.id)).toEqual(['c3', 'c2', 'c1']);
    expect(merged.find((c) => c.id === 'c2')?.platform).toBe('B2');
  });
});

describe('mergeVaultData', () => {
  function cred(id: string, platform: string, updatedAt: number): VaultCredential {
    return { id, platform, token: `tk-${id}`, createdAt: 0, updatedAt };
  }

  it('合并账号与凭证，各自按 id 去重', () => {
    const a = {
      accounts: [acct('a', 'a@x.y', 100), acct('b', 'b@x.y', 200)],
      credentials: [cred('c1', 'A', 100), cred('c2', 'B', 200)],
    };
    const b = {
      accounts: [acct('b', 'b@x.y', 200), acct('c', 'c@x.y', 300)],
      credentials: [cred('c2', 'B2', 300), cred('c3', 'C', 400)],
    };
    const merged = mergeVaultData(a, b);
    expect(merged.accounts.map((x) => x.id)).toEqual(['c', 'b', 'a']);
    expect(merged.credentials.map((x) => x.id)).toEqual(['c3', 'c2', 'c1']);
    expect(merged.credentials.find((x) => x.id === 'c2')?.platform).toBe('B2');
  });

  it('多槽位合并不修改入参', () => {
    const a = { accounts: [acct('a', 'a@x.y', 100)], credentials: [] };
    const b = { accounts: [acct('a', 'a@x.y', 100)], credentials: [cred('c1', 'A', 100)] };
    const before = JSON.stringify(a);
    const merged = mergeVaultData(a, b);
    expect(JSON.stringify(a)).toBe(before);
    expect(merged.accounts).toHaveLength(1);
    expect(merged.credentials).toHaveLength(1);
  });
});
