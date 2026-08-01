/**
 * 添加 / 编辑自定义平台 Token。数据保存在本地保险库（加密），
 * 编辑模式通过 ?id= 从 vault.data.credentials 回填。
 */
import { useLocalSearchParams, useNavigation, useRouter } from 'expo-router';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, KeyboardAvoidingView, Platform, Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { Icons } from '@/components/Icons';
import { GlassNav, PrimaryButton } from '@/components/ui';
import { spacing, useTheme } from '@/theme';
import { useVault } from '@/vault/VaultContext';

export default function CredentialFormScreen() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const router = useRouter();
  const navigation = useNavigation();
  const { id } = useLocalSearchParams<{ id?: string }>();
  const editing = !!id;
  const vault = useVault();

  const [platform, setPlatform] = useState('');
  const [token, setToken] = useState('');
  const [note, setNote] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [focused, setFocused] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const existing = useMemo(
    () => (editing ? vault.data?.credentials.find((c) => c.id === id) : undefined),
    [editing, id, vault.data],
  );

  // 编辑回填
  useEffect(() => {
    if (!editing) return;
    if (!existing) {
      Alert.alert('平台不存在', '该平台可能已被删除。');
      if (router.canGoBack()) router.back();
      else router.replace('/credentials');
      return;
    }
    setPlatform(existing.platform);
    setToken(existing.token);
    setNote(existing.note ?? '');
  }, [editing, existing, router]);

  const leave = useCallback(() => {
    if (!navigation.isFocused()) return;
    if (router.canGoBack()) router.back();
    else router.replace('/credentials');
  }, [navigation, router]);

  const onSave = useCallback(async () => {
    if (saving) return;
    if (!platform.trim()) { Alert.alert('提示', '请输入平台名称'); return; }
    if (!token.trim()) { Alert.alert('提示', '请输入 Token'); return; }
    setSaving(true);
    try {
      await vault.upsertCredential({ id, platform, token, note });
      leave();
    } catch (e) {
      Alert.alert('保存失败', e instanceof Error ? e.message : '请稍后重试');
    } finally {
      setSaving(false);
    }
  }, [saving, platform, token, note, id, vault, leave]);

  const focusProps = (name: string) => ({ onFocus: () => setFocused(name), onBlur: () => setFocused((f) => (f === name ? null : f)) });
  const fieldStyle = (name: string) => ({
    backgroundColor: t.bg3, borderWidth: 1, borderColor: focused === name ? t.ac : t.line2, borderRadius: 14,
    paddingHorizontal: 14, paddingVertical: Platform.OS === 'ios' ? 13 : 9, color: t.tx, fontSize: 15,
  });
  const label = (text: string, top = 16) => (
    <Text style={{ fontSize: 13, color: t.tx2, fontWeight: '600', marginTop: top, marginBottom: 8 }}>{text}</Text>
  );

  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
        <ScrollView
          contentContainerStyle={{ paddingTop: insets.top + 64, paddingHorizontal: spacing.pad, paddingBottom: insets.bottom + 110 }}
          keyboardShouldPersistTaps="handled"
        >
          {label('平台名称', 0)}
          <TextInput value={platform} onChangeText={setPlatform} placeholder="如 MonkeyCode、GitHub、OpenAI" placeholderTextColor={t.tx3}
            autoCapitalize="none" autoCorrect={false} editable={!saving} style={fieldStyle('platform')} {...focusProps('platform')} />
          <Text style={{ color: t.tx3, fontSize: 11.5, marginTop: 7 }}>对话里「使用 Token」时会以平台名区分，建议用服务商名称。</Text>

          {label('Token')}
          <View style={[fieldStyle('token'), { flexDirection: 'row', alignItems: 'center', paddingVertical: 0, paddingRight: 6 }]}>
            <TextInput value={token} onChangeText={setToken} placeholder="请输入 API Token" placeholderTextColor={t.tx3}
              secureTextEntry={!showToken} autoCapitalize="none" autoCorrect={false} editable={!saving}
              style={{ flex: 1, color: t.tx, fontSize: 15, paddingVertical: Platform.OS === 'ios' ? 13 : 9 }} {...focusProps('token')} />
            <Pressable onPress={() => setShowToken((v) => !v)} hitSlop={8} style={{ padding: 8 }}>
              {showToken ? <Icons.eyeOff size={19} color={t.tx2} sw={1.8} /> : <Icons.eye size={19} color={t.tx2} sw={1.8} />}
            </Pressable>
          </View>
          <Text style={{ color: t.tx3, fontSize: 11.5, marginTop: 7 }}>Token 仅加密保存在本机保险库并同步到你的云存储，不经过任何第三方。</Text>

          {label('备注（选填）')}
          <TextInput value={note} onChangeText={setNote} placeholder="用途说明，如「主账号」" placeholderTextColor={t.tx3}
            editable={!saving} style={fieldStyle('note')} {...focusProps('note')} />
        </ScrollView>
      </KeyboardAvoidingView>

      <GlassNav title={editing ? '编辑平台' : '添加平台'} onBack={leave} />
      <View style={{ position: 'absolute', left: 0, right: 0, bottom: 0, paddingHorizontal: spacing.pad, paddingTop: 12, paddingBottom: insets.bottom + 12, backgroundColor: t.bg }}>
        <PrimaryButton block label={saving ? '保存中…' : '保存'} icon={saving ? undefined : 'check'} disabled={saving} onPress={onSave} />
      </View>
    </View>
  );
}
