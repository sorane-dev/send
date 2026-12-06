// SPDX-License-Identifier: MIT OR Apache-2.0
import createQr from './vendor/qrcode.mjs';
import './vendor/jsQR.js';

export function drawQrCode(canvas, value, mode = 'Byte') {
  const qr = createQr(0, 'L');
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

export async function readResponseQrImage(file) {
  const data = await decodeQrImage(file);
  if (!data.startsWith('SPOT1:') && !data.startsWith('sdd1:')) {
    throw new Error('回答 QR を読み取れませんでした。');
  }
  return data;
}
