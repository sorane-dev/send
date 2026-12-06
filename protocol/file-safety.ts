// SPDX-License-Identifier: MIT OR Apache-2.0
// Client-side file safety, BiDi/control-char filename sanitization, dangerous
// extension & double-extension detection, magic-byte MIME mismatch checks,
// and pluggable pre-save malware scanning hooks (ClamAV / ICAP / OS AV).

export type FileRiskLevel = 'safe' | 'caution' | 'high';

export interface FileSafetyAssessment {
  sanitizedFilename: string;
  originalFilename: string;
  filenameModified: boolean;
  risk: FileRiskLevel;
  reasons: string[];
  detectedMagicType?: string;
}

export interface FileScanDecision {
  allowed: boolean;
  reason?: string;
  scanner?: string;
}

export type BeforeSaveScanHook = (input: {
  filename: string;
  declaredMimeType?: string;
  bytes?: Uint8Array;
  assessment: FileSafetyAssessment;
}) => Promise<FileScanDecision> | FileScanDecision;

export class FileBlockedBySafetyPolicyError extends Error {
  readonly assessment: FileSafetyAssessment;
  constructor(message: string, assessment: FileSafetyAssessment) {
    super(message);
    this.name = 'FileBlockedBySafetyPolicyError';
    this.assessment = assessment;
  }
}

// Unicode BiDi override/isolate controls (e.g. U+202E RLO spoofing "invoice_gpj.exe")
// plus ASCII C0/DEL and C1 control characters.
const BIDI_AND_CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

export const HIGH_RISK_EXTENSIONS = new Set([
  'exe', 'dll', 'scr', 'pif', 'com', 'bat', 'cmd', 'ps1', 'psm1', 'psd1',
  'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'msi', 'msp', 'mst',
  'lnk', 'url', 'reg', 'inf', 'cpl', 'msc', 'jar', 'jnlp', 'apk', 'aab',
  'ipa', 'dmg', 'pkg', 'app', 'command', 'sh', 'bash', 'zsh', 'csh',
  'elf', 'run', 'bin', 'iso', 'img', 'vhd', 'vhdx',
]);

export const CAUTION_EXTENSIONS = new Set([
  'html', 'htm', 'xhtml', 'mht', 'mhtml', 'svg', 'svgz', 'xml',
  'docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'ppsm',
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz',
]);

const BENIGN_DECOY_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv',
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'mp4', 'mp3',
]);

export function sanitizeAttachmentFilename(rawName: string): {
  sanitized: string;
  hadBidiOrControl: boolean;
  modified: boolean;
} {
  const input = typeof rawName === 'string' ? rawName : '';
  const hadBidiOrControl = BIDI_AND_CONTROL_RE.test(input);
  BIDI_AND_CONTROL_RE.lastIndex = 0;

  let cleaned = input.replace(BIDI_AND_CONTROL_RE, '');
  // Strip path components on both POSIX and Windows
  cleaned = cleaned.split(/[\\/]/).at(-1) ?? '';
  // Replace forbidden filesystem chars and collapse whitespace
  cleaned = cleaned.replace(/[<>:"|?*]/g, '_').trim();
  // Strip leading/trailing dots (prevents dotfiles and Windows trailing-dot bypass)
  cleaned = cleaned.replace(/^\.+/, '').replace(/[. ]+$/, '');

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    cleaned = 'attachment.bin';
  }
  if (cleaned.length > 180) {
    const extIdx = cleaned.lastIndexOf('.');
    if (extIdx > 0 && cleaned.length - extIdx <= 16) {
      const ext = cleaned.slice(extIdx);
      cleaned = cleaned.slice(0, 180 - ext.length) + ext;
    } else {
      cleaned = cleaned.slice(0, 180);
    }
  }
  return {
    sanitized: cleaned,
    hadBidiOrControl,
    modified: cleaned !== input,
  };
}

export function detectMagicFileType(headBytes?: Uint8Array): string | undefined {
  if (!headBytes || headBytes.length < 2) return undefined;
  const b = headBytes;
  if (b[0] === 0x4d && b[1] === 0x5a) return 'application/vnd.microsoft.portable-executable';
  if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
    return 'application/x-elf';
  }
  if (
    b.length >= 4 && (
      (b[0] === 0xfe && b[1] === 0xed && b[2] === 0xfa && (b[3] === 0xce || b[3] === 0xcf))
      || (b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe)
      || (b[0] === 0xce && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe)
      || (b[0] === 0xca && b[1] === 0xfe && b[2] === 0xba && b[3] === 0xbe)
    )
  ) {
    return 'application/x-mach-binary';
  }
  if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) {
    return 'application/pdf';
  }
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    return 'image/png';
  }
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    return 'image/jpeg';
  }
  if (b.length >= 4 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) {
    return 'image/gif';
  }
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 0x03 || b[2] === 0x05 || b[2] === 0x07)) {
    return 'application/zip';
  }
  if (b[0] === 0x23 && b[1] === 0x21) {
    return 'text/x-shellscript';
  }
  // Check leading ASCII/UTF-8 text for HTML or SVG
  const textHead = new TextDecoder('utf-8', { fatal: false })
    .decode(b.subarray(0, Math.min(b.length, 256)))
    .trimStart()
    .toLowerCase();
  if (textHead.startsWith('<!doctype html') || textHead.startsWith('<html') || textHead.startsWith('<script')) {
    return 'text/html';
  }
  if (textHead.startsWith('<svg') || (textHead.startsWith('<?xml') && textHead.includes('<svg'))) {
    return 'image/svg+xml';
  }
  return undefined;
}

const EXECUTABLE_MAGIC_TYPES = new Set([
  'application/vnd.microsoft.portable-executable',
  'application/x-elf',
  'application/x-mach-binary',
  'text/x-shellscript',
]);

export function assessAttachmentSafety(input: {
  filename: string;
  declaredMimeType?: string;
  headBytes?: Uint8Array;
}): FileSafetyAssessment {
  const { sanitized, hadBidiOrControl, modified } = sanitizeAttachmentFilename(input.filename);
  const reasons: string[] = [];
  let risk: FileRiskLevel = 'safe';

  const elevate = (next: FileRiskLevel) => {
    if (next === 'high' || (next === 'caution' && risk === 'safe')) risk = next;
  };

  if (hadBidiOrControl) {
    reasons.push('bidi_or_control_chars_stripped');
    elevate('high');
  }

  const parts = sanitized.toLowerCase().split('.').filter(Boolean);
  const lastExt = parts.length >= 2 ? parts[parts.length - 1] : '';
  const prevExt = parts.length >= 3 ? parts[parts.length - 2] : '';

  if (lastExt && HIGH_RISK_EXTENSIONS.has(lastExt)) {
    reasons.push(`high_risk_extension:.${lastExt}`);
    elevate('high');
    if (prevExt && BENIGN_DECOY_EXTENSIONS.has(prevExt)) {
      reasons.push(`double_extension_spoofing:.${prevExt}.${lastExt}`);
    }
  } else if (lastExt && CAUTION_EXTENSIONS.has(lastExt)) {
    reasons.push(`caution_extension:.${lastExt}`);
    elevate('caution');
  }

  const detectedMagicType = detectMagicFileType(input.headBytes);
  const declared = (input.declaredMimeType ?? '').split(';')[0].trim().toLowerCase();

  if (detectedMagicType) {
    if (EXECUTABLE_MAGIC_TYPES.has(detectedMagicType)) {
      reasons.push(`executable_magic_bytes:${detectedMagicType}`);
      elevate('high');
    }
    if ((detectedMagicType === 'text/html' || detectedMagicType === 'image/svg+xml')
      && lastExt && BENIGN_DECOY_EXTENSIONS.has(lastExt)) {
      reasons.push(`active_content_disguised_as:.${lastExt}`);
      elevate('high');
    }
    if (declared && declared !== 'application/octet-stream' && declared !== detectedMagicType) {
      // Allow ZIP container for OOXML / JAR / APK
      const zipContainerOk = detectedMagicType === 'application/zip' && (
        declared.includes('officedocument')
        || declared.includes('opendocument')
        || declared === 'application/java-archive'
        || declared === 'application/vnd.android.package-archive'
      );
      if (!zipContainerOk) {
        reasons.push(`mime_magic_mismatch:declared=${declared},detected=${detectedMagicType}`);
        elevate(EXECUTABLE_MAGIC_TYPES.has(detectedMagicType) ? 'high' : 'caution');
      }
    }
  }

  return {
    sanitizedFilename: sanitized,
    originalFilename: input.filename,
    filenameModified: modified,
    risk,
    reasons,
    ...(detectedMagicType ? { detectedMagicType } : {}),
  };
}
