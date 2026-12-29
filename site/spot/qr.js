// SPDX-License-Identifier: MIT OR Apache-2.0
import createQr from './vendor/qrcode.mjs';
import './vendor/jsQR.js';

/**
 * @param {HTMLCanvasElement} canvas
 * @param {string} value
 * @param {'Numeric' | 'Alphanumeric' | 'Byte' | 'Kanji'} [mode]
 * @param {'L' | 'M' | 'Q' | 'H'} [errorCorrection]
 */
export function drawQrCode(canvas, value, mode = 'Byte', errorCorrection = 'L') {
  const qr = createQr(0, errorCorrection);
  qr.addData(value, mode);
  qr.make();
  const modules = qr.getModuleCount();
  const scale = 6;
  const margin = 4;
  canvas.width = canvas.height = (modules + 2 * margin) * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  for (let row = 0; row < modules; row++) {
    for (let col = 0; col < modules; col++) {
      if (qr.isDark(row, col)) ctx.fillRect((col + margin) * scale, (row + margin) * scale, scale, scale);
    }
  }
}

export function drawResponseQr(canvas, value) {
  drawQrCode(canvas, value, 'Alphanumeric');
}

async function decodeQrImage(file) {
  if (file.size > 10 * 1024 * 1024) throw new Error('10 MB 以下の画像を選んでください。');
  const bitmap = await createImageBitmap(file);
  try {
    const canvas = document.createElement('canvas');
    const factor = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * factor));
    canvas.height = Math.max(1, Math.round(bitmap.height * factor));
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const result = globalThis.jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'dontInvert' });
    return result?.data ?? '';
  } finally {
    bitmap.close();
  }
}

export async function readInvitationImage(file) {
  const data = await decodeQrImage(file);
  if (!data.startsWith('sorane-spot:') && !data.startsWith('sorane-spot-ref:')) {
    throw new Error('招待 QR を読み取れませんでした。');
  }
  return data;
}

export async function readResponseQrImage(file, { acceptPrefixes = ['SPOT1:', 'sdd1:'] } = {}) {
  const data = await decodeQrImage(file);
  if (!acceptPrefixes.some((p) => data.startsWith(p))) {
    throw new Error(
      acceptPrefixes.includes('EVAC1:')
        ? '回答 QR または紙 QR 避難者証を読み取れませんでした。'
        : '回答 QR を読み取れませんでした。',
    );
  }
  return data;
}

/**
 * Starts a continuous live camera QR scanner using `getUserMedia` + native `BarcodeDetector`
 * (with automatic `jsQR` canvas fallback). Deduplicates repeated reads within `cooldownMs`.
 */
export async function startCameraQrScanner(videoEl, {
  acceptPrefixes = ['SPOT1:', 'sdd1:'],
  onDetect,
  onError = undefined,
  cooldownMs = 2500,
}) {
  if (!navigator.mediaDevices?.getUserMedia) {
    throw new Error('このブラウザではカメラを利用できません。');
  }
  const stream = await navigator.mediaDevices.getUserMedia({
    video: { facingMode: { ideal: 'environment' } },
    audio: false,
  });
  videoEl.srcObject = stream;
  videoEl.playsInline = true;
  await videoEl.play();

  const detector = typeof globalThis.BarcodeDetector === 'function'
    ? new globalThis.BarcodeDetector({ formats: ['qr_code'] })
    : null;
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const recent = new Map();
  let stopped = false;
  let timer = null;

  function matchesPrefix(value) {
    return typeof value === 'string' && acceptPrefixes.some((p) => value.startsWith(p));
  }

  async function scanFrame() {
    if (stopped) return;
    try {
      if (videoEl.readyState >= 2 && videoEl.videoWidth > 0 && videoEl.videoHeight > 0) {
        let found = '';
        if (detector) {
          const codes = await detector.detect(videoEl);
          const hit = codes.find((c) => matchesPrefix(c.rawValue));
          if (hit) found = hit.rawValue;
        }
        if (!found) {
          const factor = Math.min(1, 960 / Math.max(videoEl.videoWidth, videoEl.videoHeight));
          canvas.width = Math.max(1, Math.round(videoEl.videoWidth * factor));
          canvas.height = Math.max(1, Math.round(videoEl.videoHeight * factor));
          ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
          const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const res = globalThis.jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'dontInvert' });
          if (res && matchesPrefix(res.data)) found = res.data;
        }
        if (found) {
          const now = Date.now();
          const last = recent.get(found) || 0;
          if (now - last >= cooldownMs) {
            recent.set(found, now);
            await onDetect(found);
          }
        }
      }
    } catch (err) {
      if (onError) onError(err);
    }
    if (!stopped) {
      timer = setTimeout(scanFrame, 250);
    }
  }

  timer = setTimeout(scanFrame, 250);

  return {
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      for (const track of stream.getTracks()) track.stop();
      videoEl.srcObject = null;
    },
  };
}
