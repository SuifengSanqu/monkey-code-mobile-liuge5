/**
 * 安全存储 —— 保险库的入口页：首次设置主密码、解锁、云同步配置、
 * 修改主密码 / 从云端恢复 / 重置。
 *
 * 安全说明：
 * - 主密码只存内存，从不上传；本地与云端都是 AES-GCM 密文。
 * - 忘记主密码无法找回数据，请务必牢记。
 */
import { useRouter } from 'expo-router';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useAuth } from '@/auth/AuthContext';
import { Icons } from '@/components/Icons';
import { GlassNav, PrimaryButton } from '@/components/ui';
import { spacing, useTheme, type Theme } from '@/theme';
import { useVault } from '@/vault/VaultContext';

const fieldStyle = (focused: string | null, name: string, t: Theme) => ({
  backgroundColor: t.bg3, borderWidth: 1, borderColor: focused === name ? t.ac : t.line2, borderRadius: 14,
  paddingHorizontal: 14, paddingVertical: Platform.OS === 'ios' ? 13 : 9, color: t.tx, fontSize: 15,
});

function Label({ text, t, top = 16 }: { text: string; t: Theme; top?: number }) {
  return <Text style={{ fontSize: 13, color: t.tx2, fontWeight: '600', marginTop: top, marginBottom: 8 }}>{text}</Text>;
}

function SectionCard({ title, icon, children, t, divider = false }: { title: string; icon?: string; children: React.ReactNode; t: Theme; divider?: boolean }) {
  const I = icon ? Icons[icon] : null;
  return (
    <View style={{ backgroundColor: t.bg2, borderRadius: 18, borderWidth: StyleSheet.hairlineWidth, borderColor: t.line2, paddingHorizontal: 15, paddingTop: 14, paddingBottom: 4, ...t.shCard }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, marginBottom: 4 }}>
        {I ? <I size={16} color={t.acTx} sw={1.9} /> : null}
        <Text style={{ fontSize: 14, fontWeight: '700', color: t.tx }}>{title}</Text>
      </View>
      {children}
    </View>
  );
}

export default function VaultScreen() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const router = useRouter();
  const vault = useVault();
  const { savedAccounts, activeAccountId } = useAuth();

  // 主账号邮箱：未显式填写同步邮箱时，云端数据按它关联
  const primaryEmail = useMemo(() => {
    const active = savedAccounts.find((a) => a.id === activeAccountId);
    return active?.email || savedAccounts.find((a) => a.email)?.email || '';
  }, [savedAccounts, activeAccountId]);

  // 设置态
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [syncUrl, setSyncUrl] = useState('');
  const [syncToken, setSyncToken] = useState('');
  const [syncAccountInput, setSyncAccountInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [focused, setFocused] = useState<string | null>(null);

  // 解锁态
  const [unlockPw, setUnlockPw] = useState('');
  const [busyUnlock, setBusyUnlock] = useState(false);

  // 已解锁面板
  const [panel, setPanel] = useState<'none' | 'password' | 'sync' | 'restore'>('none');
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [newPw2, setNewPw2] = useState('');
  const [editUrl, setEditUrl] = useState('');
  const [editToken, setEditToken] = useState('');
  const [editAccount, setEditAccount] = useState('');
  const [busyPanel, setBusyPanel] = useState(false);

  useEffect(() => {
    if (vault.status === 'unlocked') {
      setEditUrl(vault.syncUrl ?? '');
      setEditToken(vault.syncToken ?? '');
      setEditAccount(vault.syncAccount ?? '');
    }
  }, [vault.status, vault.syncUrl, vault.syncToken, vault.syncAccount]);

  const focusProps = (name: string) => ({ onFocus: () => setFocused(name), onBlur: () => setFocused((f) => (f === name ? null : f)) });

  const onSetup = useCallback(async () => {
    if (busy) return;
    const p = pw.trim();
    if (!p) { Alert.alert('提示', '请输入主密码'); return; }
    if (p.length < 4) { Alert.alert('提示', '主密码至少 4 位'); return; }
    if (p !== pw2.trim()) { Alert.alert('提示', '两次输入的主密码不一致'); return; }
    const url = syncUrl.trim();
    const token = syncToken.trim();
    if (url && !token) { Alert.alert('提示', '填写了同步地址，请一并填写同步 Token'); return; }
    if (!url && token) { Alert.alert('提示', '填写了同步 Token，请一并填写同步地址'); return; }
    const account = syncAccountInput.trim() || undefined;
    setBusy(true);
    try {
      await vault.setupVault(p, url ? { url, token, account } : undefined);
      Alert.alert('已开启', '保险库已开启。账号与平台 Token 将加密保存并同步到云端。', [{ text: '好的', onPress: () => router.back() }]);
    } catch (e) {
      Alert.alert('开启失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusy(false);
    }
  }, [busy, pw, pw2, syncUrl, syncToken, syncAccountInput, vault, router]);

  const onUnlock = useCallback(async () => {
    if (busyUnlock) return;
    const p = unlockPw.trim();
    if (!p) { Alert.alert('提示', '请输入主密码'); return; }
    setBusyUnlock(true);
    try {
      await vault.unlockVault(p);
    } catch (e) {
      Alert.alert('解锁失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusyUnlock(false);
    }
  }, [busyUnlock, unlockPw, vault]);

  const onChangePassword = useCallback(async () => {
    if (busyPanel) return;
    if (!oldPw) { Alert.alert('提示', '请输入当前主密码'); return; }
    const n = newPw.trim();
    if (!n) { Alert.alert('提示', '请输入新主密码'); return; }
    if (n.length < 4) { Alert.alert('提示', '新主密码至少 4 位'); return; }
    if (n !== newPw2.trim()) { Alert.alert('提示', '两次输入的新主密码不一致'); return; }
    setBusyPanel(true);
    try {
      await vault.changeMasterPassword(oldPw.trim(), n);
      setOldPw(''); setNewPw(''); setNewPw2(''); setPanel('none');
      Alert.alert('已修改', '主密码已更新，云端数据已用新密码重新加密。');
    } catch (e) {
      Alert.alert('修改失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusyPanel(false);
    }
  }, [busyPanel, oldPw, newPw, newPw2, vault]);

  const onSaveSync = useCallback(async () => {
    if (busyPanel) return;
    const url = editUrl.trim();
    const token = editToken.trim();
    if (url && !token) { Alert.alert('提示', '填写了同步地址，请一并填写同步 Token'); return; }
    if (!url && token) { Alert.alert('提示', '填写了同步 Token，请一并填写同步地址'); return; }
    setBusyPanel(true);
    try {
      await vault.setSyncConfig({ url, token, account: editAccount.trim() || undefined });
      setPanel('none');
      Alert.alert('已保存', url ? '云同步配置已更新。' : '已关闭云同步（本地加密保存仍生效）。');
    } catch (e) {
      Alert.alert('保存失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusyPanel(false);
    }
  }, [busyPanel, editUrl, editToken, editAccount, vault]);

  const onRestore = useCallback(async () => {
    if (busyPanel) return;
    setBusyPanel(true);
    try {
      const found = await vault.restoreFromCloud();
      setPanel('none');
      Alert.alert(found ? '已恢复' : '云端暂无数据', found ? '已从云端同步账号与平台 Token。' : '云端没有找到已同步的数据。');
    } catch (e) {
      Alert.alert('恢复失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusyPanel(false);
    }
  }, [busyPanel, vault]);

  const onSave = useCallback(async () => {
    if (busyPanel) return;
    setBusyPanel(true);
    try {
      await vault.saveAndSync();
      Alert.alert('已保存', '配置已保存，并已从云端同步最新数据。');
    } catch (e) {
      Alert.alert('保存失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setBusyPanel(false);
    }
  }, [busyPanel, vault]);

  const onReset = useCallback(() => {
    Alert.alert('重置保险库', '将清空本机加密数据并删除云端同步数据。账号会保留在本地登录状态中，但平台 Token 将全部丢失，且无法恢复。确定继续吗？', [
      { text: '取消', style: 'cancel' },
      {
        text: '重置',
        style: 'destructive',
        onPress: () => void vault.resetVault().catch(() => undefined),
      },
    ]);
  }, [vault]);

  const statusLine = vault.status === 'unset'
    ? '首次使用请设置一个主密码；重装应用或更换设备时，请填写原主密码即可从云端恢复账号与 Token'
    : vault.status === 'locked'
      ? '保险库已开启，需输入主密码以启用自动同步（仅此一次）'
      : '保险库已解锁，启动后自动从云端同步';

  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
        <ScrollView
          contentContainerStyle={{ paddingTop: insets.top + 64, paddingHorizontal: spacing.pad, paddingBottom: insets.bottom + 40 }}
          keyboardShouldPersistTaps="handled"
        >
          <Text style={{ color: t.tx2, fontSize: 13, marginBottom: 16, lineHeight: 19 }}>{statusLine}。主密码只保存在你的脑中，忘记后无法找回数据。</Text>

          {vault.status === 'unset' ? (
            <>
              <SectionCard title="主密码" icon="lock" t={t}>
                <Label text="主密码" t={t} top={10} />
                <TextInput value={pw} onChangeText={setPw} placeholder="首次设置或重装恢复时填写原主密码" placeholderTextColor={t.tx3}
                  secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'pw', t)} {...focusProps('pw')} />
                <Label text="确认主密码" t={t} />
                <TextInput value={pw2} onChangeText={setPw2} placeholder="再次输入主密码" placeholderTextColor={t.tx3}
                  secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'pw2', t)} {...focusProps('pw2')} />
              </SectionCard>

              <View style={{ marginTop: 14 }}>
                <SectionCard title="云同步（可选）" icon="globe" t={t}>
                  <Label text="同步地址（Cloudflare Workers URL）" t={t} top={10} />
                  <TextInput value={syncUrl} onChangeText={setSyncUrl} placeholder="https://你的worker.workers.dev" placeholderTextColor={t.tx3}
                    autoCapitalize="none" autoCorrect={false} keyboardType="url" style={fieldStyle(focused, 'syncUrl', t)} {...focusProps('syncUrl')} />
                  <Label text="同步 Token（Workers 写鉴权）" t={t} />
                  <TextInput value={syncToken} onChangeText={setSyncToken} placeholder="部署 Worker 时生成的随机 Token" placeholderTextColor={t.tx3}
                    secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'syncToken', t)} {...focusProps('syncToken')} />
                  <Label text="同步邮箱（云端数据按它关联）" t={t} />
                  <TextInput value={syncAccountInput} onChangeText={setSyncAccountInput} placeholder={primaryEmail ? `留空则用登录账号 ${primaryEmail}` : '你的登录邮箱'} placeholderTextColor={t.tx3}
                    autoCapitalize="none" autoCorrect={false} keyboardType="email-address" style={fieldStyle(focused, 'syncAccount', t)} {...focusProps('syncAccount')} />
                  <Text style={{ color: t.tx3, fontSize: 11.5, marginTop: 7, marginBottom: 10 }}>首次使用：新设主密码并同步后，此后添加的账号会加密自动上传。重装应用 / 新设备：输入同一个主密码 + 地址 + Token + 邮箱，即可自动拉取云端全部数据，无需重新录入。</Text>
                </SectionCard>
              </View>

              <View style={{ marginTop: 18 }}>
                <PrimaryButton block label={busy ? '开启中…' : '开启保险库'} icon={busy ? undefined : 'lock'} disabled={busy} onPress={onSetup} />
              </View>
            </>
          ) : vault.status === 'locked' ? (
            <>
              <SectionCard title="启用自动同步" icon="lock" t={t}>
                <Label text="主密码" t={t} top={10} />
                <TextInput value={unlockPw} onChangeText={setUnlockPw} placeholder="输入主密码" placeholderTextColor={t.tx3}
                  secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'unlock', t)} {...focusProps('unlock')} />
                <Text style={{ color: t.tx3, fontSize: 11.5, marginTop: 7, marginBottom: 12 }}>输入主密码后即启用自动同步，之后重启应用无需再解锁。会从云端拉取本机所有已登录账号对应的加密数据并解密合并。</Text>
              </SectionCard>
              <View style={{ marginTop: 18 }}>
                <PrimaryButton block label={busyUnlock ? '启用中…' : '启用自动同步'} icon={busyUnlock ? undefined : 'check'} disabled={busyUnlock} onPress={onUnlock} />
              </View>
              <Pressable onPress={onReset} style={({ pressed }) => [{ alignItems: 'center', paddingVertical: 14, marginTop: 6 }, pressed && { opacity: 0.6 }]}>
                <Text style={{ color: t.tx3, fontSize: 13 }}>忘记主密码，重置保险库</Text>
              </Pressable>
            </>
          ) : (
            <>
              <SectionCard title="状态" icon="shield" t={t}>
                <InfoRow label="云同步" value={vault.syncConfigured ? '已开启' : '未开启'} t={t} />
                <InfoRow label="同步地址" value={vault.syncUrl ?? '—'} t={t} monospace />
                <InfoRow label="同步账号" value={vault.syncAccount ?? '—'} t={t} monospace />
                {vault.lastSyncAt ? <InfoRow label="最近同步" value={new Date(vault.lastSyncAt).toLocaleString()} t={t} /> : null}
                {vault.syncError ? <InfoRow label="同步异常" value={vault.syncError} t={t} danger /> : null}
                <InfoRow label="平台 Token 数" value={`${vault.data?.credentials.length ?? 0} 个`} t={t} />
                <InfoRow label="账号数" value={`${vault.data?.accounts.length ?? 0} 个`} t={t} divider />
              </SectionCard>

              <View style={{ marginTop: 14 }}>
                <SectionCard title="操作" icon="sparkle" t={t}>
                  <ActionRow icon="download" label="从云端恢复" sub="拉取云端数据并合并到本机" onPress={() => setPanel(panel === 'restore' ? 'none' : 'restore')} t={t} divider />
                  {panel === 'restore' ? (
                    <View style={{ paddingVertical: 10 }}>
                      <PrimaryButton block label={busyPanel ? '恢复中…' : '立即恢复'} icon={busyPanel ? undefined : 'download'} disabled={busyPanel} onPress={onRestore} />
                    </View>
                  ) : null}
                  <ActionRow icon="edit" label="修改主密码" sub="更换后云端将用新密码重新加密" onPress={() => setPanel(panel === 'password' ? 'none' : 'password')} t={t} divider />
                  {panel === 'password' ? (
                    <View style={{ paddingTop: 8 }}>
                      <Label text="当前主密码" t={t} top={2} />
                      <TextInput value={oldPw} onChangeText={setOldPw} placeholder="当前主密码" placeholderTextColor={t.tx3} secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'old', t)} {...focusProps('old')} />
                      <Label text="新主密码" t={t} />
                      <TextInput value={newPw} onChangeText={setNewPw} placeholder="至少 4 位" placeholderTextColor={t.tx3} secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'new', t)} {...focusProps('new')} />
                      <Label text="确认新主密码" t={t} />
                      <TextInput value={newPw2} onChangeText={setNewPw2} placeholder="再次输入新主密码" placeholderTextColor={t.tx3} secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'new2', t)} {...focusProps('new2')} />
                      <View style={{ paddingVertical: 10 }}>
                        <PrimaryButton block label={busyPanel ? '修改中…' : '修改主密码'} icon={busyPanel ? undefined : 'check'} disabled={busyPanel} onPress={onChangePassword} />
                      </View>
                    </View>
                  ) : null}
                  <ActionRow icon="globe" label="云同步设置" sub={vault.syncConfigured ? '修改地址 / Token / 邮箱' : '开启后可在重装时恢复'} onPress={() => setPanel(panel === 'sync' ? 'none' : 'sync')} t={t} divider />
                  {panel === 'sync' ? (
                    <View style={{ paddingTop: 8 }}>
                      <Label text="同步地址" t={t} top={2} />
                      <TextInput value={editUrl} onChangeText={setEditUrl} placeholder="https://你的worker.workers.dev" placeholderTextColor={t.tx3} autoCapitalize="none" autoCorrect={false} keyboardType="url" style={fieldStyle(focused, 'editUrl', t)} {...focusProps('editUrl')} />
                      <Label text="同步 Token" t={t} />
                      <TextInput value={editToken} onChangeText={setEditToken} placeholder="Worker 写鉴权 Token" placeholderTextColor={t.tx3} secureTextEntry autoCapitalize="none" autoCorrect={false} style={fieldStyle(focused, 'editToken', t)} {...focusProps('editToken')} />
                      <Label text="同步邮箱" t={t} />
                      <TextInput value={editAccount} onChangeText={setEditAccount} placeholder="云端数据按此邮箱关联，与主密码无关" placeholderTextColor={t.tx3} autoCapitalize="none" autoCorrect={false} keyboardType="email-address" style={fieldStyle(focused, 'editAccount', t)} {...focusProps('editAccount')} />
                      <View style={{ paddingVertical: 10 }}>
                        <PrimaryButton block label={busyPanel ? '保存中…' : '保存同步设置'} icon={busyPanel ? undefined : 'check'} disabled={busyPanel} onPress={onSaveSync} />
                      </View>
                    </View>
                  ) : null}
                </SectionCard>
              </View>

              <View style={{ marginTop: 16, flexDirection: 'row', gap: 10 }}>
                <Pressable onPress={onSave} disabled={busyPanel} style={{ flex: 1, alignItems: 'center', paddingVertical: 13, borderRadius: 16, backgroundColor: t.bg2, ...t.shCard }}>
                  <Text style={{ color: t.tx, fontSize: 14.5, fontWeight: '600' }}>{busyPanel ? '保存中…' : '保存'}</Text>
                </Pressable>
                <Pressable onPress={onReset} style={{ flex: 1, alignItems: 'center', paddingVertical: 13, borderRadius: 16, backgroundColor: t.bg2, ...t.shCard }}>
                  <Text style={{ color: t.red, fontSize: 14.5, fontWeight: '600' }}>重置保险库</Text>
                </Pressable>
              </View>
            </>
          )}
        </ScrollView>
      </KeyboardAvoidingView>

      <GlassNav title="安全存储" onBack={() => router.back()} />
    </View>
  );
}

function InfoRow({ label, value, t, monospace, danger, divider }: { label: string; value: string; t: Theme; monospace?: boolean; danger?: boolean; divider?: boolean }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 11, borderTopWidth: divider ? StyleSheet.hairlineWidth : 0, borderColor: t.line }}>
      <Text style={{ fontSize: 13.5, color: t.tx2 }}>{label}</Text>
      <Text numberOfLines={2} style={{ marginLeft: 'auto', maxWidth: '65%', fontSize: 13, fontWeight: '600', color: danger ? t.red : t.tx, fontFamily: monospace ? 'monospace' : undefined, textAlign: 'right' }}>{value}</Text>
    </View>
  );
}

function ActionRow({ icon, label, sub, onPress, t, divider }: { icon: string; label: string; sub: string; onPress: () => void; t: Theme; divider: boolean }) {
  const I = Icons[icon] ?? Icons.sparkle;
  return (
    <Pressable onPress={onPress} style={({ pressed }) => [{ flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 13, borderTopWidth: divider ? StyleSheet.hairlineWidth : 0, borderColor: t.line }, pressed && { opacity: 0.6 }]}>
      <View style={{ width: 32, height: 32, borderRadius: 9, backgroundColor: t.bg3, alignItems: 'center', justifyContent: 'center' }}>
        <I size={16} color={t.acTx} sw={1.9} />
      </View>
      <View style={{ flex: 1, minWidth: 0 }}>
        <Text style={{ fontSize: 14.5, fontWeight: '600', color: t.tx }}>{label}</Text>
        <Text numberOfLines={1} style={{ fontSize: 11.5, color: t.tx3, marginTop: 1 }}>{sub}</Text>
      </View>
      <Icons.chevron size={15} color={t.tx3} sw={1.9} />
    </Pressable>
  );
}
