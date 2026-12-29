// SPDX-License-Identifier: MIT OR Apache-2.0
// Ambient declarations for browser-only APIs and vendored spot QR libraries
// used by site/ scripts under TypeScript checkJs.

interface Window {
  webkitAudioContext?: typeof AudioContext;
  showSaveFilePicker?: (options?: any) => Promise<any>;
}

declare var jsQR: (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: string },
) => { data: string } | null;

declare var BarcodeDetector: {
  new (options?: { formats?: string[] }): {
    detect(image: ImageBitmapSource): Promise<Array<{ rawValue: string }>>;
  };
};

declare module '*/vendor/qrcode.mjs' {
  interface QrCodeInstance {
    addData(data: string, mode?: 'Numeric' | 'Alphanumeric' | 'Byte' | 'Kanji'): void;
    make(): void;
    getModuleCount(): number;
    isDark(row: number, col: number): boolean;
  }
  export default function createQr(
    typeNumber: number,
    errorCorrectionLevel: 'L' | 'M' | 'Q' | 'H',
  ): QrCodeInstance;
}

declare module '*/vendor/jsQR.js';
