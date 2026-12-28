/*
 * Minimal WinZip AES-256 (AE-2) single-entry ZIP writer.
 * Uses the WinZip AES format; the encrypted payload is created locally.
 * AES block primitive: compact AES-256 implementation; KDF/HMAC use WebCrypto.
 */
(() => {
  'use strict';

  function gfMul(a, b) {
    let p = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) p ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xff;
      if (hi) a ^= 0x1b;
      b >>>= 1;
    }
    return p;
  }

  function gfPow(a, n) {
    let out = 1;
    while (n) {
      if (n & 1) out = gfMul(out, a);
      a = gfMul(a, a);
      n >>>= 1;
    }
    return out;
  }

  function makeSBox() {
    const box = new Uint8Array(256);
    for (let x = 0; x < 256; x++) {
      const inv = x === 0 ? 0 : gfPow(x, 254);
      let y = inv ^ ((inv << 1) | (inv >>> 7)) ^ ((inv << 2) | (inv >>> 6)) ^
        ((inv << 3) | (inv >>> 5)) ^ ((inv << 4) | (inv >>> 4)) ^ 0x63;
      box[x] = y & 0xff;
    }
    return box;
  }
  const SBOX = makeSBox();

  function expandAes256Key(key) {
    if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('AES-256 key must be 32 bytes');
    const schedule = new Uint8Array(240);
    schedule.set(key);
    let generated = 32;
    let rcon = 1;
    const temp = new Uint8Array(4);
    while (generated < 240) {
      for (let i = 0; i < 4; i++) temp[i] = schedule[generated - 4 + i];
      if (generated % 32 === 0) {
        const first = temp[0];
        temp[0] = SBOX[temp[1]] ^ rcon;
        temp[1] = SBOX[temp[2]];
        temp[2] = SBOX[temp[3]];
        temp[3] = SBOX[first];
        rcon = gfMul(rcon, 2);
      } else if (generated % 32 === 16) {
        for (let i = 0; i < 4; i++) temp[i] = SBOX[temp[i]];
      }
      for (let i = 0; i < 4; i++) {
        schedule[generated] = schedule[generated - 32] ^ temp[i];
        generated++;
      }
    }
    return schedule;
  }

  function aes256EncryptBlock(block, schedule) {
    const s = new Uint8Array(block);
    for (let i = 0; i < 16; i++) s[i] ^= schedule[i];

    for (let round = 1; round <= 14; round++) {
      for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];

      const t = new Uint8Array(s);
      for (let row = 0; row < 4; row++) {
        for (let col = 0; col < 4; col++) {
          s[row + 4 * col] = t[row + 4 * ((col + row) & 3)];
        }
      }

      if (round !== 14) {
        for (let col = 0; col < 4; col++) {
          const i = 4 * col;
          const a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
          const all = a0 ^ a1 ^ a2 ^ a3;
          s[i]     ^= all ^ gfMul(a0 ^ a1, 2);
          s[i + 1] ^= all ^ gfMul(a1 ^ a2, 2);
          s[i + 2] ^= all ^ gfMul(a2 ^ a3, 2);
          s[i + 3] ^= all ^ gfMul(a3 ^ a0, 2);
        }
      }
      const offset = round * 16;
      for (let i = 0; i < 16; i++) s[i] ^= schedule[offset + i];
    }
    return s;
  }

  function concat(...parts) {
    const size = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(size);
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  function u16(n) { return new Uint8Array([n & 255, (n >>> 8) & 255]); }
  function u32(n) { return new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]); }

  async function deriveWinZipKeys(password, salt) {
    const material = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({
      name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 1000
    }, material, 66 * 8);
    const all = new Uint8Array(bits);
    return { aes: all.slice(0, 32), hmac: all.slice(32, 64), verifier: all.slice(64, 66) };
  }

  async function hmacSha1(keyBytes, data) {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  }

  function winZipCtr(data, aesKey) {
    const schedule = expandAes256Key(aesKey);
    const out = new Uint8Array(data.length);
    const counter = new Uint8Array(16);
    let blockNo = 1;
    for (let offset = 0; offset < data.length; offset += 16, blockNo++) {
      // WinZip AES uses a 32-bit little-endian counter in the first four bytes.
      counter[0] = blockNo & 255;
      counter[1] = (blockNo >>> 8) & 255;
      counter[2] = (blockNo >>> 16) & 255;
      counter[3] = (blockNo >>> 24) & 255;
      const stream = aes256EncryptBlock(counter, schedule);
      const count = Math.min(16, data.length - offset);
      for (let i = 0; i < count; i++) out[offset + i] = data[offset + i] ^ stream[i];
    }
    return out;
  }

  function dosDateTime(date = new Date()) {
    const year = Math.max(1980, date.getFullYear());
    const time = (date.getHours() << 11) | (date.getMinutes() << 5) | (Math.floor(date.getSeconds() / 2));
    const day = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
    return { time, date: day };
  }

  async function createWinZipAes256(content, password, internalName = 'history-backup.json') {
    if (typeof password !== 'string' || password.length < 12) throw new Error('ZIPパスワードは12文字以上にしてください。');
    const plain = typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
    const filename = new TextEncoder().encode(internalName);
    if (filename.length > 65535) throw new Error('ZIP内ファイル名が長すぎます。');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keys = await deriveWinZipKeys(password, salt);
    const encrypted = winZipCtr(plain, keys.aes);
    const auth = (await hmacSha1(keys.hmac, encrypted)).slice(0, 10);
    const aesPayload = concat(salt, keys.verifier, encrypted, auth);

    const { time, date } = dosDateTime();
    const extra = concat(u16(0x9901), u16(7), u16(2), new Uint8Array([0x41, 0x45, 3]), u16(0));
    const flags = 0x0801; // UTF-8 names + encrypted entry
    const method = 99;    // WinZip AES wrapper method
    const crc = 0;        // AE-2 stores no plaintext CRC

    const local = concat(
      u32(0x04034b50), u16(51), u16(flags), u16(method), u16(time), u16(date),
      u32(crc), u32(aesPayload.length), u32(plain.length),
      u16(filename.length), u16(extra.length), filename, extra
    );

    const central = concat(
      u32(0x02014b50), u16(0x033f), u16(51), u16(flags), u16(method), u16(time), u16(date),
      u32(crc), u32(aesPayload.length), u32(plain.length),
      u16(filename.length), u16(extra.length), u16(0), u16(0), u16(0), u32(0), u32(0),
      filename, extra
    );
    const centralOffset = local.length + aesPayload.length;
    const end = concat(
      u32(0x06054b50), u16(0), u16(0), u16(1), u16(1),
      u32(central.length), u32(centralOffset), u16(0)
    );
    return new Blob([local, aesPayload, central, end], { type: 'application/zip' });
  }

  globalThis.createWinZipAes256 = createWinZipAes256;
})();
