// SPDX-License-Identifier: MIT

// "Open in app" links for the receive page. Everything here is derived from
// the in-memory transfer code; nothing is ever put into a server-visible URL.

export type AppPlatform = "ios" | "android" | "desktop";

export const DEFAULT_ANDROID_PACKAGE = "io.zyno.sp2p";

// Returns the platform an SP2P app exists for, or null (Linux and others).
export function detectAppPlatform(ua: string, maxTouchPoints: number): AppPlatform | null {
  if (/Android/i.test(ua)) return "android";
  if (/iPhone|iPad|iPod/.test(ua)) return "ios";
  // iPadOS Safari reports a Macintosh UA; a real Mac has no multi-touch.
  if (/Macintosh/.test(ua)) return maxTouchPoints > 1 ? "ios" : "desktop";
  if (/Windows NT/.test(ua)) return "desktop";
  return null;
}

export interface AppStoreConfig {
  appleAppStoreId: string;
  androidPackage: string;
}

export function playStoreURL(pkg: string): string {
  return `https://play.google.com/store/apps/details?id=${encodeURIComponent(pkg)}`;
}

export function appStoreURL(id: string): string {
  return `https://apps.apple.com/app/id${encodeURIComponent(id)}`;
}

// Security note: on iOS, macOS and Windows sp2p:// is an unverified custom
// scheme. Another installed app could register it and receive the code when
// the user taps "Open in app". Android's package= pins the app. Verified https
// links (Universal Links, via the server's -apple-app-ids) are stronger for
// links opened outside Safari.
//
// Builds the link that opens the transfer in the native app.
//   iOS / desktop: sp2p://<host>/r#<code>
//   Android:       an intent:// URL carrying the code as ?c= (the fragment is
//                  reserved for the Intent extras), with a code-free Play
//                  Store fallback when the app is missing.
export function buildAppLink(platform: AppPlatform, host: string, code: string, cfg: AppStoreConfig): string {
  if (platform !== "android") return `sp2p://${host}/r#${code}`;
  const pkg = cfg.androidPackage || DEFAULT_ANDROID_PACKAGE;
  const fallback = cfg.androidPackage ? `S.browser_fallback_url=${encodeURIComponent(playStoreURL(pkg))};` : "";
  return `intent://${host}/r?c=${code}#Intent;scheme=sp2p;package=${pkg};${fallback}end`;
}
