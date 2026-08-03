/**
 * 自建 OTA（expo-updates，非 EAS）。
 *  - 只更新 JS bundle + assets，原生改动仍需重新出包；runtimeVersion 不匹配的旧包收不到。
 *  - 开发模式 / 未启用 updates 时全部空操作（__DEV__ 下 expo-updates 关闭）。
 */
import { useCallback, useEffect, useRef } from 'react';
import { AppState } from 'react-native';
import Constants from 'expo-constants';
import * as Updates from 'expo-updates';
import { GITHUB_RELEASE_REPO } from '@/config';

export type OtaResult = 'updated' | 'none' | 'disabled' | 'error';

/** 检查并下载更新（不重启）。下载成功的更新会在下次冷启动自动生效，或调用方主动 reloadAsync。 */
export async function checkAndFetchOta(): Promise<OtaResult> {
  if (__DEV__ || !Updates.isEnabled) return 'disabled';
  try {
    const res = await Updates.checkForUpdateAsync();
    if (!res.isAvailable) return 'none';
    await Updates.fetchUpdateAsync();
    return 'updated';
  } catch {
    return 'error';
  }
}

export async function applyOta(): Promise<void> {
  await Updates.reloadAsync();
}

export type OtaCheck =
  | { status: 'disabled' }
  | { status: 'none' }
  | { status: 'error'; message?: string }
  | { status: 'available'; updateId: string; createdAt: Date | null };

/** 只检查、不下载：返回可更新版本信息，交给 UI 展示并让用户决定是否更新。 */
export async function checkOta(): Promise<OtaCheck> {
  if (__DEV__ || !Updates.isEnabled) return { status: 'disabled' };
  try {
    const res = await Updates.checkForUpdateAsync();
    if (!res.isAvailable) return { status: 'none' };
    const m = res.manifest as { id?: string; createdAt?: string } | undefined;
    return { status: 'available', updateId: m?.id ?? '', createdAt: m?.createdAt ? new Date(m.createdAt) : null };
  } catch (e) {
    return { status: 'error', message: e instanceof Error ? e.message : undefined };
  }
}

/** 下载并立即重启以应用更新（用户确认后调用）。 */
export async function downloadAndApplyOta(): Promise<void> {
  await Updates.fetchUpdateAsync();
  await Updates.reloadAsync();
}

/** 已安装的原生版本（来自安装包，与 OTA 无关）。 */
export function installedAppVersion(): string {
  return Constants.nativeAppVersion ?? Constants.expoConfig?.version ?? '';
}

/** 当前运行的 OTA 更新 id（即 manifest id；内置启动、无 OTA 时为 null）。作为版本号后缀展示用。 */
export function currentOtaId(): string | null {
  return Updates.updateId ?? null;
}

export type AppUpdate = { version: string; url: string } | null;
const APP_VERSION_RE = /^\d+$/;

function isHttpUrl(value: string): boolean {
  return /^https?:\/\//i.test(value);
}

/**
 * 检查是否有更新的「原生版本」（新安装包）。比 OTA 优先：原生改动 OTA 推不动，
 * 必须引导用户去装新包。返回 null 表示原生已是最新（此时再去查 OTA）。
 * 版本号取自 GitHub Release 的 tag（如 v260608 → 260608），下载地址取该 Release 的 APK 资产。
 */
export async function checkAppUpdate(): Promise<AppUpdate> {
  const installed = installedAppVersion();
  if (!installed) return null;
  try {
    const res = await fetch(`https://api.github.com/repos/${GITHUB_RELEASE_REPO}/releases/latest`, { cache: 'no-store' });
    if (!res.ok) return null;
    const j = (await res.json()) as {
      tag_name?: unknown;
      assets?: { name?: unknown; browser_download_url?: unknown }[];
    };
    const version = typeof j?.tag_name === 'string' ? j.tag_name.trim().replace(/^v/i, '') : '';
    const apk = (j?.assets ?? []).find(
      (a) => typeof a?.name === 'string' && /\.apk$/i.test(a.name) && typeof a?.browser_download_url === 'string',
    );
    const url = typeof apk?.browser_download_url === 'string' ? apk.browser_download_url.trim() : '';
    if (!APP_VERSION_RE.test(version) || !isHttpUrl(url)) return null;
    if (version > installed) {
      return { version, url };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * 启动 + 每次回到前台时静默检查并下载更新；本次会话首次下载成功时回调一次 onReady
 * （交给调用方决定是否提示重启，避免反复打扰）。
 */
export function useOtaAutoUpdate(onReady: () => void) {
  const prompted = useRef(false);
  const onReadyRef = useRef(onReady);
  onReadyRef.current = onReady;

  const run = useCallback(() => {
    void checkAndFetchOta().then((r) => {
      if (r === 'updated' && !prompted.current) {
        prompted.current = true;
        onReadyRef.current();
      }
    });
  }, []);

  useEffect(() => {
    run();
    const sub = AppState.addEventListener('change', (s) => {
      if (s === 'active') run();
    });
    return () => sub.remove();
  }, [run]);
}
