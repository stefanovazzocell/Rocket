export interface AttachmentMimeWarning {
  detectedType: string;
  warning: string;
}

const EXECUTABLE_OR_SCRIPT = new Set(['pe/exe', 'elf', 'mach-o', 'shebang', 'html', 'svg']);

const RISKY_EXTENSIONS = new Set([
  'html',
  'htm',
  'svg',
  'xhtml',
  'hta',
  'mhtml',
  'xml',
  'js',
  'mjs',
  'cjs',
  'jse',
  'wsf',
  'bat',
  'cmd',
  'ps1',
  'sh',
  'command',
  'exe',
  'scr',
  'lnk',
  'vbs',
  'msi',
  'jar',
  'app',
  'dmg',
  'pkg',
  'apk',
  'reg',
  'cpl',
  'com',
  'pif',
  'msc',
  'url',
  'desktop',
  'chm',
  'iso',
  'img',
  'docm',
  'xlsm',
]);

/**
 * Sanitizes an untrusted attachment filename by stripping path separators,
 * control characters, Unicode format characters (`\p{Cf}`), invisible Hangul/Braille
 * blank fillers, soft hyphens, and leading/trailing dots, while capping length at 255.
 */
export function sanitizeFilename(name: string): string {
  let cleaned = name
    .replace(/[/\\]+/g, '_')
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u115f\u1160\u180e\u2800\u3164\uffa0\p{Cf}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/\.{2,}/g, '.')
    .replace(/^\.+|\.+$/g, '')
    .trim();
  if (!cleaned) return 'attachment';
  if (cleaned.length > 255) {
    const dot = cleaned.lastIndexOf('.');
    if (dot > 0 && cleaned.length - dot <= 32) {
      const ext = cleaned.slice(dot);
      const base = cleaned.slice(0, 255 - ext.length).replace(/\.+$/g, '').trim();
      cleaned = (base || 'attachment') + ext;
    } else {
      cleaned = cleaned.slice(0, 255).replace(/\.+$/g, '').trim();
    }
  }
  return cleaned || 'attachment';
}

const SNIFF_PREFIX_BYTES = 4096;

const EXT_EXPECTATIONS = new Map<string, string[]>([
  ['png', ['png']],
  ['jpg', ['jpeg']],
  ['jpeg', ['jpeg']],
  ['gif', ['gif']],
  ['webp', ['webp']],
  ['pdf', ['pdf']],
  ['zip', ['zip']],
  ['mp4', ['mp4']],
  ['m4v', ['mp4']],
]);

function hasPrefix(b: Uint8Array, seq: number[], offset = 0): boolean {
  if (b.byteLength < offset + seq.length) return false;
  for (let i = 0; i < seq.length; i++) {
    if (b[offset + i] !== seq[i]) return false;
  }
  return true;
}

function decodeSniffText(head: Uint8Array): string {
  if (head.byteLength >= 2 && head[0] === 0xff && head[1] === 0xfe) {
    return new TextDecoder('utf-16le', { fatal: false }).decode(head.subarray(2));
  }
  if (head.byteLength >= 2 && head[0] === 0xfe && head[1] === 0xff) {
    return new TextDecoder('utf-16be', { fatal: false }).decode(head.subarray(2));
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(head).replace(/^\uFEFF/, '');
}

function stripLeadingMarkupPrologs(text: string): string {
  let s = text.trimStart();
  for (;;) {
    if (s.startsWith('<?')) {
      const end = s.indexOf('?>');
      if (end === -1) break;
      s = s.slice(end + 2).trimStart();
      continue;
    }
    if (s.startsWith('<!--')) {
      const end = s.indexOf('-->');
      if (end === -1) break;
      s = s.slice(end + 3).trimStart();
      continue;
    }
    break;
  }
  return s;
}

function detectMagicType(head: Uint8Array): string | null {
  if (hasPrefix(head, [0x4d, 0x5a])) return 'pe/exe';
  if (hasPrefix(head, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (
    hasPrefix(head, [0xfe, 0xed, 0xfa, 0xce]) || hasPrefix(head, [0xfe, 0xed, 0xfa, 0xcf]) ||
    hasPrefix(head, [0xce, 0xfa, 0xed, 0xfe]) || hasPrefix(head, [0xcf, 0xfa, 0xed, 0xfe]) ||
    hasPrefix(head, [0xca, 0xfe, 0xba, 0xbe]) || hasPrefix(head, [0xbe, 0xba, 0xfe, 0xca])
  ) return 'mach-o';
  if (hasPrefix(head, [0x50, 0x4b, 0x03, 0x04]) || hasPrefix(head, [0x50, 0x4b, 0x05, 0x06]) || hasPrefix(head, [0x50, 0x4b, 0x07, 0x08])) return 'zip';
  if (hasPrefix(head, [0x25, 0x50, 0x44, 0x46, 0x2d])) return 'pdf';
  if (hasPrefix(head, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (hasPrefix(head, [0xff, 0xd8, 0xff])) return 'jpeg';
  if (hasPrefix(head, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || hasPrefix(head, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) return 'gif';
  if (hasPrefix(head, [0x52, 0x49, 0x46, 0x46]) && hasPrefix(head, [0x57, 0x45, 0x42, 0x50], 8)) return 'webp';
  if (hasPrefix(head, [0x66, 0x74, 0x79, 0x70], 4)) return 'mp4';
  if (hasPrefix(head, [0x23, 0x21])) return 'shebang';

  const text = stripLeadingMarkupPrologs(decodeSniffText(head).toLowerCase());
  if (text.startsWith('<svg')) return 'svg';
  if (
    text.startsWith('<html') ||
    text.startsWith('<!doctype') ||
    text.startsWith('<script') ||
    text.startsWith('<head') ||
    text.startsWith('<body') ||
    text.startsWith('<iframe') ||
    text.startsWith('<object')
  ) {
    return 'html';
  }
  return null;
}

/**
 * Inspects up to the first 4 KiB of an attachment and warns if its filename extension
 * is executable/script-risky, conflicts with an executable/script/HTML/SVG header,
 * or fails to match expected magic bytes for known image/binary extensions.
 */
export function checkAttachmentMimeMismatch(filename: string, bytes: Uint8Array): AttachmentMimeWarning | null {
  const detectedType = detectMagicType(bytes.subarray(0, SNIFF_PREFIX_BYTES));

  const dot = filename.lastIndexOf('.');
  const ext = dot >= 0 ? filename.slice(dot + 1).toLowerCase() : '';

  if (detectedType && EXECUTABLE_OR_SCRIPT.has(detectedType) && ext !== detectedType) {
    return { detectedType, warning: `Header mismatch: .${ext || 'file'} looks like ${detectedType}` };
  }
  if (RISKY_EXTENSIONS.has(ext)) {
    const typeLabel = detectedType ?? ext;
    return { detectedType: typeLabel, warning: `Potentially dangerous file type: .${ext}` };
  }
  const expected = EXT_EXPECTATIONS.get(ext);
  if (expected && (!detectedType || !expected.includes(detectedType))) {
    const actual = detectedType ?? 'unknown';
    return { detectedType: actual, warning: `Header mismatch: .${ext} looks like ${actual}` };
  }
  return null;
}
