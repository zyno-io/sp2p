// SPDX-License-Identifier: MIT

import QRCode from "qrcode";

// drawQR renders the share link into a canvas (CSP-safe, no data URLs).
export function drawQR(canvas: HTMLCanvasElement, url: string): void {
  QRCode.toCanvas(canvas, url, {
    width: 160,
    margin: 2,
    // Dark modules on a light background scan most reliably.
    color: { dark: "#15171c", light: "#ffffff" },
  }).catch(() => {
    // The link is still shown as text; the QR is a convenience.
  });
}
