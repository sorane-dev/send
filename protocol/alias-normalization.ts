// SPDX-License-Identifier: MIT OR Apache-2.0
// Pure variant normalization helpers for Japanese corporate numbers, org names, and Basic 4 Info.

export type TrustLevel = 'self_asserted' | 'idp_verified' | 'vc_attested';

export interface Basic4InfoInput {
  name: string;
  birthDate: string;
  address: string;
  sex: string;
}

export interface NormalizedBasic4Info {
  name: string;
  birthDate: string; // YYYY-MM-DD
  address: string;
  sex: '1' | '2' | '9';
}

const VARIANT_KANJI_MAP: Record<string, string> = {
  '髙': '高',
  '﨑': '崎',
  '齊': '斉',
  '齋': '斉',
  '邊': '辺',
  '邉': '辺',
  '渡': '渡',
  '廣': '広',
  '國': '国',
  '學': '学',
  '體': '体',
  '澤': '沢',
  '濱': '浜',
  '櫻': '桜',
  '黑': '黒',
  '榮': '栄',
  '嶋': '島',
  '嶌': '島',
  '條': '条',
  '眞': '真',
  '惠': '恵',
  '龍': '竜',
  '德': '徳',
  '萬': '万',
  '圓': '円',
  '壽': '寿',
  '澁': '渋',
  '劍': '剣',
  '實': '実',
  '亞': '亜',
  '靜': '静',
  '藝': '芸',
};

function normalizeVariantKanji(text: string): string {
  let out = '';
  for (const ch of text) {
    out += VARIANT_KANJI_MAP[ch] ?? ch;
  }
  return out;
}

export function isValidCorporateNumber(raw: string): boolean {
  const digits = raw.normalize('NFKC').replace(/[\s\-−ー―‐]/g, '');
  if (!/^\d{13}$/.test(digits)) return false;
  const checkDigit = Number(digits[0]);
  let sum = 0;
  for (let i = 1; i <= 12; i++) {
    // Position from right (1-indexed): n = 13 - i
    const n = 13 - i;
    const weight = n % 2 === 1 ? 1 : 2;
    sum += Number(digits[i]) * weight;
  }
  const expected = 9 - (sum % 9);
  return checkDigit === expected;
}

export function normalizeJapaneseCorporateNumber(raw: string): string {
  const digits = raw.normalize('NFKC').replace(/[\s\-−ー―‐]/g, '');
  if (!isValidCorporateNumber(digits)) {
    throw new Error(`Invalid Japanese corporate number: ${raw}`);
  }
  return digits;
}

export function corporateAliasKey(corporateNumber: string, department?: string): string {
  const digits = normalizeJapaneseCorporateNumber(corporateNumber);
  if (!department) return `corp:jp:${digits}`;
  const cleanDept = validateCorporateDepartmentId(department);
  return `corp:jp:${digits}#${cleanDept}`;
}

export function validateCorporateDepartmentId(raw: string): string {
  const dept = String(raw || '').normalize('NFKC').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(dept)) {
    throw new Error(`Invalid corporate department id: ${raw}`);
  }
  return dept;
}

export function formatCorporateAliasKey(corporateNumber: string, department?: string): string {
  return corporateAliasKey(corporateNumber, department);
}

export function parseCorporateAliasKey(aliasKey: string): { corporateNumber: string; department?: string } | null {
  const trimmed = String(aliasKey || '').trim();
  if (!trimmed.startsWith('corp:jp:')) return null;
  const rest = trimmed.slice('corp:jp:'.length);
  const hashIdx = rest.indexOf('#');
  try {
    if (hashIdx === -1) {
      return { corporateNumber: normalizeJapaneseCorporateNumber(rest) };
    }
    const corpRaw = rest.slice(0, hashIdx);
    const deptRaw = rest.slice(hashIdx + 1);
    return {
      corporateNumber: normalizeJapaneseCorporateNumber(corpRaw),
      department: validateCorporateDepartmentId(deptRaw),
    };
  } catch {
    return null;
  }
}

export function normalizeJapaneseOrgName(raw: string): string {
  let s = raw.normalize('NFKC').trim();
  s = normalizeVariantKanji(s);
  s = s
    .replace(/\(株\)|（株）|㈱/g, '株式会社')
    .replace(/\(有\)|（有）|㈲/g, '有限会社')
    .replace(/\(同\)|（同）/g, '合同会社')
    .replace(/\(一社\)|（一社）/g, '一般社団法人')
    .replace(/\(一財\)|（一財）/g, '一般財団法人')
    .replace(/\(公社\)|（公社）/g, '公益社団法人')
    .replace(/\(公財\)|（公財）/g, '公益財団法人')
    .replace(/[\s\u3000・･]+/g, '')
    .toLowerCase();
  return s;
}

export function normalizePersonName(raw: string): string {
  const nfkc = raw.normalize('NFKC').trim();
  return normalizeVariantKanji(nfkc)
    .replace(/[\s\u3000・･]+/g, '')
    .toLowerCase();
}

const ERA_BASE_YEAR: Record<string, number> = {
  明治: 1867, M: 1867,
  大正: 1911, T: 1911,
  昭和: 1925, S: 1925,
  平成: 1988, H: 1988,
  令和: 2018, R: 2018,
};

export function normalizeBirthDate(raw: string): string {
  const s = raw.normalize('NFKC').trim().replace(/\s+/g, '');
  let year: number;
  let month: number;
  let day: number;

  const eraMatch = s.match(/^(明治|大正|昭和|平成|令和|M|T|S|H|R)(元|\d{1,2})[年/.-](\d{1,2})[月/.-](\d{1,2})日?$/i);
  if (eraMatch) {
    const eraKey = eraMatch[1].length === 1 ? eraMatch[1].toUpperCase() : eraMatch[1];
    const base = ERA_BASE_YEAR[eraKey];
    if (!base) throw new Error(`Unknown Japanese era: ${eraMatch[1]}`);
    const eraYear = eraMatch[2] === '元' ? 1 : Number(eraMatch[2]);
    year = base + eraYear;
    month = Number(eraMatch[3]);
    day = Number(eraMatch[4]);
  } else {
    const isoMatch = s.match(/^(\d{4})[年/.-](\d{1,2})[月/.-](\d{1,2})日?$/);
    const compactMatch = s.match(/^(\d{4})(\d{2})(\d{2})$/);
    if (isoMatch) {
      year = Number(isoMatch[1]);
      month = Number(isoMatch[2]);
      day = Number(isoMatch[3]);
    } else if (compactMatch) {
      year = Number(compactMatch[1]);
      month = Number(compactMatch[2]);
      day = Number(compactMatch[3]);
    } else {
      throw new Error(`Unrecognized birthDate format: ${raw}`);
    }
  }

  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year
    || dt.getUTCMonth() + 1 !== month
    || dt.getUTCDate() !== day
  ) {
    throw new Error(`Invalid calendar date: ${raw}`);
  }
  const mm = String(month).padStart(2, '0');
  const dd = String(day).padStart(2, '0');
  return `${year}-${mm}-${dd}`;
}

const KANJI_DIGITS: Record<string, string> = {
  '〇': '0', '零': '0',
  '一': '1', '二': '2', '三': '3', '四': '4',
  '五': '5', '六': '6', '七': '7', '八': '8', '九': '9',
};

function replaceSimpleKanjiNumbers(text: string): string {
  return text.replace(/[〇零一二三四五六七八九十]+/g, (token) => {
    if (token === '十') return '10';
    if (token.includes('十')) {
      const [tensRaw, onesRaw] = token.split('十');
      const tens = tensRaw ? Number(KANJI_DIGITS[tensRaw] ?? tensRaw) : 1;
      const ones = onesRaw ? Number(KANJI_DIGITS[onesRaw] ?? onesRaw) : 0;
      if (Number.isFinite(tens) && Number.isFinite(ones)) {
        return String(tens * 10 + ones);
      }
    }
    let digits = '';
    for (const ch of token) {
      digits += KANJI_DIGITS[ch] ?? ch;
    }
    return digits;
  });
}

export function normalizeAddress(raw: string): string {
  let s = raw.normalize('NFKC').trim();
  s = normalizeVariantKanji(s);
  s = replaceSimpleKanjiNumbers(s);
  s = s
    .replace(/[−ー―‐]/g, '-')
    .replace(/(\d+)(丁目|番地|番|号)/g, '$1-')
    .replace(/-+/g, '-')
    .replace(/-$/g, '')
    .replace(/[\s\u3000]+/g, '')
    .toLowerCase();
  return s;
}

export function normalizeSex(raw: string): '1' | '2' | '9' {
  const s = raw.normalize('NFKC').trim().toLowerCase();
  if (s === '1' || s === 'm' || s === 'male' || s === '男' || s === '男性') return '1';
  if (s === '2' || s === 'f' || s === 'female' || s === '女' || s === '女性') return '2';
  return '9';
}

export function normalizeBasic4Info(input: Basic4InfoInput): NormalizedBasic4Info {
  const name = normalizePersonName(input.name);
  if (!name) throw new Error('Empty person name');
  const birthDate = normalizeBirthDate(input.birthDate);
  const address = normalizeAddress(input.address);
  if (!address) throw new Error('Empty address');
  const sex = normalizeSex(input.sex);
  return { name, birthDate, address, sex };
}
