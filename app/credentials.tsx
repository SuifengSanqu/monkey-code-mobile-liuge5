/**
 * 自定义平台 —— 用户自有平台 Token 管理（如 MonkeyCode、GitHub、OpenAI 等）。
 * 数据保存在本地保险库（AES-GCM 加密，可云同步），解锁后才能查看与管理。
 */
import * as Clipboard from 'expo-clipboard';
import { useRouter } from 'expo-router';
import React, { useCallback, useState } from 'react';
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { Icons } from '@/components/Icons';
import { Card, EmptyView, GlassNav, IconButton, PrimaryButton, Toast } from '@/components/ui';
import { useVault } from '@/vault/VaultContext';
import { spacing, useTheme } from '@/theme';

function maskToken(token: string): string {
  const t = token.trim();
  if (t.length <= 6) return '•'.repeat(t.length);
  return `${t.slice(0, 3)}${'•'.repeat(Math.min(8, t.length - 4))}${t.slice(-3)}`;
}

function CredentialRow({ platform, note, masked, onPress, onCopy, onDelete, divider, t }: {
  platform: string; note?: string; masked: string; onPress: () => void; onCopy: () => void; onDelete: () => void; divider: boolean; t: ReturnType<typeof useTheme>;
}) {
  return (
    <Pressable onPress={onPress} style={({ pressed }) => [{ flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 13, borderTopWidth: divider ? StyleSheet.hairlineWidth : 0, borderColor: t.line }, pressed && { opacity: 0.55 }]}>
      <View style={{ width: 34, height: 34, borderRadius: 9, backgroundColor: t.bg4, alignItems: 'center', justifyContent: 'center' }}>
        <Icons.globe size={18} color={t.acTx} sw={1.8} />
      </View>
      <View style={{ flex: 1, minWidth: 0 }}>
        <Text numberOfLines={1} style={{ fontSize: 14.5, fontWeight: '600', color: t.tx }}>{platform || '未命名平台'}</Text>
        <Text numberOfLines={1} style={{ fontSize: 11.5, color: t.tx3, marginTop: 2, fontFamily: 'monospace' }}>
          {note ? `${note} · ` : ''}{masked}
        </Text>
      </View>
      <View style={{ flexDirection: 'row', alignItems: 'center' }}>
        <IconButton icon="copy" iconSize={17} size={34} color={t.acTx} sw={1.8} onPress={onCopy} />
        <IconButton icon="trash" iconSize={17} size={34} color={t.red} sw={1.8} onPress={onDelete} />
      </View>
      <Icons.chevron size={16} color={t.tx3} sw={1.9} style={{ marginLeft: -6 }} />
    </Pressable>
  );
}

export default function CredentialsScreen() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const router = useRouter();
  const vault = useVault();

  const [toast, setToast] = useState<string | null>(null);
  const flashToast = useCallback((msg: string) => { setToast(msg); setTimeout(() => setToast(null), 2200); }, []);

  const onDelete = useCallback((id: string, platform: string) => {
    Alert.alert('删除平台', `确定要删除「${platform}」的 Token 吗？`, [
      { text: '取消', style: 'cancel' },
      {
        text: '删除',
        style: 'destructive',
        onPress: () => void vault.removeCredential(id),
      },
    ]);
  }, [vault]);

  const onCopy = useCallback(async (token: string, platform: string) => {
    await Clipboard.setStringAsync(token);
    flashToast(`已复制「${platform}」的 Token`);
  }, [flashToast]);

  const locked = vault.status !== 'unlocked';
  const credentials = vault.data?.credentials ?? [];

  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <ScrollView
        contentContainerStyle={{ flexGrow: 1, paddingTop: insets.top + 64, paddingHorizontal: spacing.pad, paddingBottom: insets.bottom + 96 }}
      >
        {locked ? (
          <>
            <EmptyView
              icon="lock"
              title="保险库未解锁"
              subtitle={'解锁安全存储后\n即可查看与使用平台 Token'}
            />
            <PrimaryButton block label="去解锁" icon="lock" onPress={() => router.push('/vault')} />
          </>
        ) : credentials.length === 0 ? (
          <EmptyView
            title="还没有平台 Token"
            subtitle={'添加平台后，在对话里即可\n一键把 Token 注入给 Agent'}
          />
        ) : (
          <Card style={{ paddingHorizontal: 15, paddingVertical: 3 }}>
            {credentials.map((c, i) => (
              <CredentialRow
                key={c.id}
                platform={c.platform}
                note={c.note}
                masked={maskToken(c.token)}
                divider={i !== 0}
                onPress={() => router.push({ pathname: '/credential-form', params: { id: c.id } })}
                onCopy={() => void onCopy(c.token, c.platform)}
                onDelete={() => onDelete(c.id, c.platform)}
                t={t}
              />
            ))}
          </Card>
        )}
      </ScrollView>

      <GlassNav title="自定义平台" onBack={() => router.back()} />
      {!locked ? (
        <View style={{ position: 'absolute', left: 0, right: 0, bottom: 0, paddingHorizontal: spacing.pad, paddingTop: 12, paddingBottom: insets.bottom + 12, backgroundColor: t.bg }}>
          <PrimaryButton block label="添加平台" icon="plus" onPress={() => router.push('/credential-form')} />
        </View>
      ) : null}
      {toast ? <Toast text={toast} bottom={insets.bottom + 96} /> : null}
    </View>
  );
}
