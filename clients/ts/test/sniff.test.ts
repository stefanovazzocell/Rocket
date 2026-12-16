import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { checkAttachmentMimeMismatch, sanitizeFilename } from '../src/sniff.ts';
import { utf8Encode } from '../src/encoding.ts';

describe('sniff', () => {
  it('returns null when magic bytes match extension or are plain text', () => {
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0]);
    assert.equal(checkAttachmentMimeMismatch('photo.png', png), null);

    const pdf = utf8Encode('%PDF-1.7\n...');
    assert.equal(checkAttachmentMimeMismatch('report.pdf', pdf), null);

    const txt = utf8Encode('Just plain notes.\n');
    assert.equal(checkAttachmentMimeMismatch('notes.txt', txt), null);

    // Prototype property names as extensions must not throw
    assert.equal(checkAttachmentMimeMismatch('payload.toString', png), null);
    assert.equal(checkAttachmentMimeMismatch('payload.constructor', pdf), null);
  });

  it('detects executables, scripts, HTML/SVG, and mismatched binary headers', () => {
    const mz = new Uint8Array([0x4d, 0x5a, 0x90, 0x00]);
    const peRes = checkAttachmentMimeMismatch('backup.png', mz);
    assert.equal(peRes?.detectedType, 'pe/exe');
    assert.match(peRes?.warning ?? '', /pe\/exe/);

    const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02]);
    assert.equal(checkAttachmentMimeMismatch('doc.pdf', elf)?.detectedType, 'elf');

    const macho = new Uint8Array([0xcf, 0xfa, 0xed, 0xfe, 0x07]);
    assert.equal(checkAttachmentMimeMismatch('pic.jpg', macho)?.detectedType, 'mach-o');

    const shebang = utf8Encode('#!/bin/sh\nrm -rf /\n');
    assert.equal(checkAttachmentMimeMismatch('readme.txt', shebang)?.detectedType, 'shebang');

    const svg = utf8Encode('  <svg xmlns="http://www.w3.org/2000/svg"><script/></svg>');
    assert.equal(checkAttachmentMimeMismatch('avatar.png', svg)?.detectedType, 'svg');

    const html = utf8Encode('<!DOCTYPE html><html><body>hi</body></html>');
    assert.equal(checkAttachmentMimeMismatch('invoice.txt', html)?.detectedType, 'html');

    const zipAsJpg = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
    assert.equal(checkAttachmentMimeMismatch('photo.jpg', zipAsJpg)?.detectedType, 'zip');
  });

  it('catches UTF-16 BOM, XML prolog, HTML comment, >64B whitespace, and fail-closed/risky extensions', () => {
    // >64 bytes whitespace + HTML comment + <script>
    const paddedScript = utf8Encode(' '.repeat(120) + '<!-- comment --><script>alert(1)</script>');
    assert.equal(checkAttachmentMimeMismatch('notes.txt', paddedScript)?.detectedType, 'html');

    // XML prolog + comment + <svg>
    const xmlSvg = utf8Encode('<?xml version="1.0" encoding="UTF-8"?><!-- c --><svg xmlns="http://www.w3.org/2000/svg"/>');
    assert.equal(checkAttachmentMimeMismatch('pic.png', xmlSvg)?.detectedType, 'svg');

    // UTF-16 LE BOM + <iframe
    const str = '<iframe src="x">';
    const utf16le = new Uint8Array(2 + str.length * 2);
    utf16le[0] = 0xff;
    utf16le[1] = 0xfe;
    for (let i = 0; i < str.length; i++) {
      utf16le[2 + i * 2] = str.charCodeAt(i);
      utf16le[2 + i * 2 + 1] = 0;
    }
    assert.equal(checkAttachmentMimeMismatch('doc.txt', utf16le)?.detectedType, 'html');

    // Fail-closed EXT_EXPECTATIONS: .png with plain text must warn
    const fakePng = utf8Encode('not actually a png file');
    assert.equal(checkAttachmentMimeMismatch('fake.png', fakePng)?.detectedType, 'unknown');

    // Risky executable/script extensions must warn even with matching or plain text content
    assert.ok(checkAttachmentMimeMismatch('page.html', utf8Encode('<html></html>')) !== null);
    assert.ok(checkAttachmentMimeMismatch('icon.svg', utf8Encode('<svg/>')) !== null);
    assert.ok(checkAttachmentMimeMismatch('run.ps1', utf8Encode('Write-Host hi')) !== null);
    assert.ok(checkAttachmentMimeMismatch('script.js', utf8Encode('console.log(1)')) !== null);
  });

  it('strips invisible Unicode fillers in sanitizeFilename and flags expanded risky extensions (F-14)', () => {
    const spoofed = 'photo.jpg\u3164\u115f\u1160\uffa0\u2800\u2060\u00ad\u180e\u202e.jar';
    assert.equal(sanitizeFilename(spoofed), 'photo.jpg.jar');
    assert.equal(sanitizeFilename('\u3164\u2800\u200b'), 'attachment');
    assert.equal(sanitizeFilename('../secret/.env'), '_secret_.env');

    const benign = utf8Encode('payload');
    for (const name of [
      'app.jar',
      'run.sh',
      'launch.command',
      'installer.dmg',
      'pkg.pkg',
      'mobile.apk',
      'mod.mjs',
      'mod.cjs',
      'script.jse',
      'task.wsf',
      'keys.reg',
      'panel.cpl',
      'old.com',
      'shortcut.pif',
      'console.msc',
      'link.url',
      'app.desktop',
      'help.chm',
      'disk.iso',
      'disk.img',
      'macro.docm',
      'sheet.xlsm',
      'feed.xml',
      'archive.mhtml',
    ]) {
      assert.ok(
        checkAttachmentMimeMismatch(name, benign) !== null,
        `expected ${name} to be flagged as risky`,
      );
    }
  });
});
