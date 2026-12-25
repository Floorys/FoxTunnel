/* Happ / v2RayTun / INCY deep-link resolver. Pure functions: no browser APIs, no network.
 * RSA and ChaCha20-Poly1305 implementations follow hpwnr v1.0.3:
 * https://github.com/Omegaplexx/hpwnr (crypt..crypt5, v2raytun://crypt/).
 * INCY crypt1 follows Happwner's IncyCrypto (AES-256-GCM, local bundled key).
 */
/* global globalThis */
"use strict";
(function (root) {
  if (!root.FoxTunnelHappKeys && typeof module !== "undefined" && module.exports && typeof require === "function") {
    require("./happ-keys.js");
  }
  const KEY_DATA = root.FoxTunnelHappKeys || {};
  const HAPP_MODES = ["crypt", "crypt2", "crypt3", "crypt4", "crypt5"];
  const HAPP_LINK = /^happ:\/\/(crypt\d*)\/([\s\S]*)$/i;
  const MAX_INPUT = 2 * 1024 * 1024;
  const INCY_KEY = hexBytes("f6d40ea0c8a8899d7c682d09ba0d4165dfe2b3dd45e6bb3e25cb233cf00c2462");
  const keyCache = new Map();

  /* ---------- bytes / base64 ---------- */
  function hexBytes(hex) {
    if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) throw new Error("Некорректный hex.");
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function b64Bytes(input) {
    const raw = typeof input === "string" ? input : String.fromCharCode.apply(null, input);
    const v = raw.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "").replace(/=+$/, "");
    if (!/^[A-Za-z0-9+/]*$/.test(v) || v.length % 4 === 1) throw new Error("Некорректный base64.");
    if (v.length > MAX_INPUT * 2) throw new Error("Ссылка слишком длинная.");
    const bin = atob(v + "=".repeat((4 - v.length % 4) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function decodeBase64Text(text) {
    const clean = String(text || "").trim();
    if (!clean || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean)) return null;
    const body = clean.replace(/=+$/, "");
    const hasStd = /[+/]/.test(body);
    const hasUrl = /[-_]/.test(body);
    if (hasStd && hasUrl) return null;
    const v = body.replace(/-/g, "+").replace(/_/g, "/");
    if (v.length % 4 === 1) return null;
    let bytes;
    try { bytes = b64Bytes(v); } catch { return null; }
    if (!bytes.length || bytes.some(b => b === 0 || b === 0x7f || (b < 0x20 && b !== 9 && b !== 10 && b !== 13))) return null;
    try { return utf8(bytes); } catch { return null; }
  }
  function utf8(bytes) { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  function ascii(text) { return Uint8Array.from(text, c => c.charCodeAt(0) & 255); }
  function swapPairsBytes(bytes) {
    const out = bytes.slice();
    for (let i = 0; i + 1 < out.length; i += 2) { const t = out[i]; out[i] = out[i + 1]; out[i + 1] = t; }
    return out;
  }
  function bytesToBig(bytes) {
    let x = 0n;
    for (const v of bytes) x = (x << 8n) | BigInt(v);
    return x;
  }
  function bigToBytes(x, len) {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 255n); x >>= 8n; }
    return out;
  }
  function modPow(base, exp, mod) {
    let result = 1n;
    base %= mod;
    while (exp > 0n) {
      if (exp & 1n) result = (result * base) % mod;
      base = (base * base) % mod;
      exp >>= 1n;
    }
    return result;
  }

  /* ---------- RSA private keys (PKCS#1 and PKCS#8 DER) ---------- */
  function derRead(buf, pos) {
    if (pos + 2 > buf.length) throw new Error("Happ: обрезанный ключ.");
    const tag = buf[pos++];
    let len = buf[pos++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4 || pos + n > buf.length) throw new Error("Happ: некорректный DER.");
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
    }
    if (pos + len > buf.length) throw new Error("Happ: обрезанный DER.");
    return { tag, start: pos, end: pos + len };
  }
  function readRsaFields(der, start) {
    const version = derRead(der, start);
    if (version.tag !== 0x02) throw new Error("Happ: ключ не RSA.");
    const n = derRead(der, version.end);
    const e = derRead(der, n.end);
    const d = derRead(der, e.end);
    if (n.tag !== 0x02 || e.tag !== 0x02 || d.tag !== 0x02) throw new Error("Happ: ключ не RSA.");
    return { n: bytesToBig(der.subarray(n.start, n.end)), d: bytesToBig(der.subarray(d.start, d.end)) };
  }
  function parsePrivateKey(b64) {
    const der = b64Bytes(b64);
    const outer = derRead(der, 0);
    if (outer.tag !== 0x30) throw new Error("Happ: ключ не DER-последовательность.");
    const version = derRead(der, outer.start);
    if (version.tag !== 0x02) throw new Error("Happ: ключ не RSA.");
    const next = derRead(der, version.end);
    if (next.tag === 0x02) return readRsaFields(der, outer.start); // PKCS#1
    if (next.tag === 0x30) {
      const octet = derRead(der, next.end);
      if (octet.tag !== 0x04) throw new Error("Happ: ключ не PKCS#8.");
      const inner = derRead(der, octet.start);
      if (inner.tag !== 0x30 || inner.end > octet.end) throw new Error("Happ: ключ не PKCS#8.");
      return readRsaFields(der, inner.start);
    }
    throw new Error("Happ: неизвестный формат RSA-ключа.");
  }
  function loadKey(b64) {
    if (!keyCache.has(b64)) keyCache.set(b64, parsePrivateKey(b64));
    return keyCache.get(b64);
  }
  function keySize(key) { return Math.ceil(key.n.toString(16).length / 2); }

  /* ---------- RSA PKCS#1 v1.5 decrypt, block by block ---------- */
  function rsaDecryptBlock(ciphertext, key) {
    const k = keySize(key);
    if (ciphertext.length !== k) throw new Error("Happ: неверная длина RSA-блока.");
    const c = bytesToBig(ciphertext);
    if (c >= key.n) throw new Error("Happ: RSA-блок вне диапазона.");
    const em = bigToBytes(modPow(c, key.d, key.n), k);
    if (em[0] !== 0 || em[1] !== 2) throw new Error("Happ: RSA-расшифровка не удалась (неверный ключ?).");
    let i = 2;
    while (i < em.length && em[i] !== 0) i++;
    if (i < 10 || i >= em.length) throw new Error("Happ: RSA-расшифровка не удалась (неверный ключ?).");
    return em.subarray(i + 1);
  }
  function rsaDecryptBlocks(ciphertext, key) {
    const k = keySize(key);
    if (!ciphertext.length || ciphertext.length % k !== 0) {
      throw new Error("Happ: длина шифртекста не кратна размеру RSA-блока.");
    }
    const blocks = ciphertext.length / k;
    if (blocks > 256) throw new Error("Happ: слишком много RSA-блоков.");
    const parts = [];
    let total = 0;
    for (let off = 0; off < ciphertext.length; off += k) {
      const part = rsaDecryptBlock(ciphertext.subarray(off, off + k), key);
      parts.push(part);
      total += part.length;
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const part of parts) { out.set(part, at); at += part.length; }
    return out;
  }

  /* ---------- ChaCha20-Poly1305 (RFC 8439) ---------- */
  const rotl = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
  function le32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
  function chachaBlock(key, counter, nonce) {
    const s = new Uint32Array(16);
    s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for (let i = 0; i < 8; i++) s[4 + i] = le32(key, i * 4);
    s[12] = counter >>> 0;
    for (let i = 0; i < 3; i++) s[13 + i] = le32(nonce, i * 4);
    const x = Uint32Array.from(s);
    const qr = (a, b, c, d) => {
      x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
      x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
      x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
      x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
    };
    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) {
      const v = (x[i] + s[i]) >>> 0;
      out[i * 4] = v & 255; out[i * 4 + 1] = (v >>> 8) & 255; out[i * 4 + 2] = (v >>> 16) & 255; out[i * 4 + 3] = v >>> 24;
    }
    return out;
  }
  function chachaXor(key, nonce, counter, data) {
    const out = new Uint8Array(data.length);
    for (let off = 0; off < data.length; off += 64) {
      const block = chachaBlock(key, counter++, nonce);
      const n = Math.min(64, data.length - off);
      for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ block[i];
    }
    return out;
  }
  function poly1305(key, msg) {
    const leBig = b => { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; };
    const r = leBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    const s = leBig(key.subarray(16, 32));
    const p = (1n << 130n) - 5n;
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
      const chunk = msg.subarray(i, i + 16);
      acc = ((acc + leBig(chunk) + (1n << BigInt(8 * chunk.length))) * r) % p;
    }
    const tag = (acc + s) & ((1n << 128n) - 1n);
    const out = new Uint8Array(16);
    let t = tag;
    for (let i = 0; i < 16; i++) { out[i] = Number(t & 255n); t >>= 8n; }
    return out;
  }
  function chachaPolyDecrypt(key, nonce, sealed) {
    if (key.length !== 32 || nonce.length !== 12) throw new Error("Happ: неверные параметры ChaCha20.");
    if (sealed.length < 16) throw new Error("Happ: слишком короткий шифртекст.");
    const ct = sealed.subarray(0, sealed.length - 16);
    const tag = sealed.subarray(sealed.length - 16);
    const polyKey = chachaBlock(key, 0, nonce).subarray(0, 32);
    const padded = Math.ceil(ct.length / 16) * 16;
    const mac = new Uint8Array(padded + 16);
    mac.set(ct);
    new DataView(mac.buffer).setBigUint64(padded + 8, BigInt(ct.length), true);
    const expected = poly1305(polyKey, mac);
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag[i];
    if (diff) throw new Error("Happ: проверка ChaCha20-Poly1305 не пройдена.");
    return chachaXor(key, nonce, 1, ct);
  }

  /* ---------- AES-256-GCM for INCY crypt1 (decrypt only) ---------- */
  const aesSbox = (() => {
    const mul = (a, b) => {
      let p = 0;
      for (let i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        const hi = a & 0x80;
        a = (a << 1) & 0xff;
        if (hi) a ^= 0x1b;
        b >>= 1;
      }
      return p;
    };
    const rot = (v, n) => ((v << n) | (v >> (8 - n))) & 255;
    const inv = a => {
      if (!a) return 0;
      let r = 1, base = a, exp = 254;
      while (exp) { if (exp & 1) r = mul(r, base); base = mul(base, base); exp >>= 1; }
      return r;
    };
    const box = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      const y = inv(i);
      box[i] = y ^ rot(y, 1) ^ rot(y, 2) ^ rot(y, 3) ^ rot(y, 4) ^ 0x63;
    }
    return box;
  })();
  const xtime = x => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 255;
  function aesSubWord(w) {
    return (aesSbox[(w >>> 24) & 255] << 24) | (aesSbox[(w >>> 16) & 255] << 16) |
      (aesSbox[(w >>> 8) & 255] << 8) | aesSbox[w & 255];
  }
  function aesExpandKey(key) {
    if (key.length !== 32) throw new Error("INCY: неверная длина AES-ключа.");
    const nk = 8, nr = 14;
    const w = new Uint32Array(4 * (nr + 1));
    for (let i = 0; i < nk; i++) w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
    let rcon = 1;
    for (let i = nk; i < w.length; i++) {
      let t = w[i - 1];
      if (i % nk === 0) {
        t = aesSubWord(((t << 8) | (t >>> 24)) >>> 0) ^ (rcon << 24);
        rcon = xtime(rcon);
      } else if (i % nk === 4) t = aesSubWord(t);
      w[i] = (w[i - nk] ^ t) >>> 0;
    }
    return w;
  }
  function aesRound(state, w, round) {
    for (let i = 0; i < 16; i++) state[i] = aesSbox[state[i]];
    for (let r = 1; r < 4; r++) {
      const t = [state[r], state[4 + r], state[8 + r], state[12 + r]];
      for (let c = 0; c < 4; c++) state[4 * c + r] = t[(c + r) % 4];
    }
    if (round < 14) {
      for (let c = 0; c < 4; c++) {
        const i = 4 * c, a0 = state[i], a1 = state[i + 1], a2 = state[i + 2], a3 = state[i + 3];
        const t = a0 ^ a1 ^ a2 ^ a3;
        state[i] ^= t ^ xtime(a0 ^ a1);
        state[i + 1] ^= t ^ xtime(a1 ^ a2);
        state[i + 2] ^= t ^ xtime(a2 ^ a3);
        state[i + 3] ^= t ^ xtime(a3 ^ a0);
      }
    }
    for (let c = 0; c < 4; c++) {
      const k = w[round * 4 + c];
      state[4 * c] ^= (k >>> 24) & 255;
      state[4 * c + 1] ^= (k >>> 16) & 255;
      state[4 * c + 2] ^= (k >>> 8) & 255;
      state[4 * c + 3] ^= k & 255;
    }
  }
  function aesEncryptBlock(block, w) {
    const s = block.slice();
    for (let c = 0; c < 4; c++) {
      const k = w[c];
      s[4 * c] ^= (k >>> 24) & 255;
      s[4 * c + 1] ^= (k >>> 16) & 255;
      s[4 * c + 2] ^= (k >>> 8) & 255;
      s[4 * c + 3] ^= k & 255;
    }
    for (let r = 1; r <= 14; r++) aesRound(s, w, r);
    return s;
  }
  function ghashMul(x, y) {
    let z = 0n, v = y;
    for (let i = 0; i < 128; i++) {
      if ((x >> BigInt(127 - i)) & 1n) z ^= v;
      const lsb = v & 1n;
      v >>= 1n;
      if (lsb) v ^= 0xe1n << 120n;
    }
    return z;
  }
  function inc32(block) {
    let v = (((block[12] << 24) | (block[13] << 16) | (block[14] << 8) | block[15]) >>> 0) + 1 >>> 0;
    block[12] = v >>> 24; block[13] = (v >>> 16) & 255; block[14] = (v >>> 8) & 255; block[15] = v & 255;
    return block;
  }
  function aesGcmOpen(key, iv, sealed) {
    if (sealed.length < 16) throw new Error("INCY: слишком короткий шифртекст.");
    const w = aesExpandKey(key);
    const h = bytesToBig(aesEncryptBlock(new Uint8Array(16), w));
    const ct = sealed.subarray(0, sealed.length - 16);
    const tag = sealed.subarray(sealed.length - 16);
    const j0 = new Uint8Array(16);
    j0.set(iv); j0[15] = 1;
    let y = 0n;
    for (let off = 0; off < ct.length; off += 16) {
      const block = new Uint8Array(16);
      block.set(ct.subarray(off, off + 16));
      y = ghashMul(y ^ bytesToBig(block), h);
    }
    y = ghashMul(y ^ (BigInt(ct.length) * 8n), h);
    const mask = bytesToBig(aesEncryptBlock(j0, w));
    const expected = bigToBytes(y ^ mask, 16);
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag[i];
    if (diff) throw new Error("INCY: не удалось расшифровать ссылку (повреждена или неверный ключ).");
    const out = new Uint8Array(ct.length);
    let counter = j0.slice();
    for (let off = 0; off < ct.length; off += 16) {
      inc32(counter);
      const stream = aesEncryptBlock(counter, w);
      const n = Math.min(16, ct.length - off);
      for (let i = 0; i < n; i++) out[off + i] = ct[off + i] ^ stream[i];
    }
    return out;
  }

  /* ---------- Happ ---------- */
  function parseInput(value) {
    const text = String(value || "").trim();
    const m = HAPP_LINK.exec(text);
    if (!m) return null;
    const name = m[1].toLowerCase();
    return { mode: HAPP_MODES.indexOf(name) >= 0 ? HAPP_MODES.indexOf(name) : null, name, payload: m[2] };
  }
  function isHappLink(value) { return parseInput(value) !== null; }

  function decryptCryptRsa(mode, payload) {
    const b64 = KEY_DATA.pkcs1 && KEY_DATA.pkcs1[mode];
    if (!b64) throw new Error("Happ: не загружены встроенные ключи.");
    const ciphertext = b64Bytes(payload);
    if (!ciphertext.length) throw new Error("Happ: пустой шифртекст.");
    return utf8(rsaDecryptBlocks(ciphertext, loadKey(b64)));
  }
  function decryptCrypt5(payload) {
    const shuffled = payload.replace(/[\s\S]{4}/g, block => block[2] + block[3] + block[0] + block[1]);
    if (shuffled.length < 8) throw new Error("Happ: crypt5 — слишком короткая ссылка.");
    const marker = shuffled.slice(0, 4) + shuffled.slice(-4);
    const body = shuffled.slice(4, -4);
    if (body.length < 13) throw new Error("Happ: crypt5 — слишком короткое тело.");
    const keyB64 = KEY_DATA.crypt5 && KEY_DATA.crypt5[marker];
    if (!keyB64) throw new Error(`Happ: неизвестный crypt5-маркер ${marker}.`);
    const key = loadKey(keyB64);
    const preferSalted = body.length > 12 && !/[0-9]/.test(body[12]);
    const layouts = preferSalted ? [true, false] : [false, true];
    let lastErr;
    for (const salted of layouts) {
      try { return decryptCrypt5Body(body, key, salted); } catch (err) { lastErr = err; }
    }
    throw lastErr;
  }
  function decryptCrypt5Body(body, key, salted) {
    const nonce = ascii(body.slice(0, 12));
    let lenStart = 12, salt = null;
    if (salted) {
      if (body.length < 22) throw new Error("Happ: crypt5 — слишком короткий заголовок.");
      salt = ascii(body.slice(14, 22));
      lenStart = 22;
    }
    const rest = body.slice(lenStart);
    const digits = /^\d+/.exec(rest);
    if (!digits) throw new Error("Happ: crypt5 — не найдена длина сегмента.");
    const segLen = Number(digits[0]);
    if (!Number.isSafeInteger(segLen)) throw new Error("Happ: crypt5 — некорректная длина сегмента.");
    const packed = rest.slice(digits[0].length);
    if (!packed.length || packed.length < 1 + segLen) throw new Error("Happ: crypt5 — сегмент обрезан.");
    const urlB64 = packed.slice(1, 1 + segLen);
    const rsaCipher = packed.slice(1 + segLen);
    const rsaPlain = rsaDecryptBlock(b64Bytes(rsaCipher), key);
    const rsaValue = b64Bytes(utf8(swapPairsBytes(rsaPlain)));
    if (rsaValue.length !== 32) throw new Error("Happ: неверная длина ключа ChaCha20.");
    const chachaKey = rsaValue.slice();
    if (salt) for (let i = 0; i < 32; i++) chachaKey[i] ^= salt[i % 8];
    const intermediate = chachaPolyDecrypt(chachaKey, nonce, b64Bytes(urlB64));
    return utf8(b64Bytes(utf8(swapPairsBytes(intermediate))));
  }

  /* ---------- v2RayTun ---------- */
  function decryptV2Payload(payload) {
    const ciphertext = b64Bytes(payload.trim());
    if (!ciphertext.length) throw new Error("v2RayTun: пустой шифртекст.");
    let lastErr = new Error("v2RayTun: не удалось расшифровать ссылку.");
    for (const keyB64 of Object.values(KEY_DATA.v2 || {})) {
      const key = loadKey(keyB64);
      try {
        const text = utf8(rsaDecryptBlocks(ciphertext, key)).trim();
        if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(text)) return text;
        lastErr = new Error("v2RayTun: результат расшифровки не похож на ссылку.");
      } catch (err) { lastErr = err; }
    }
    throw new Error(`v2RayTun: не удалось расшифровать ссылку (${lastErr.message.replace(/^v2RayTun: /, "")}).`);
  }
  function isV2Link(value) { return /^v2raytun:\/\/crypt\//i.test(String(value || "").trim()); }

  /* ---------- INCY crypt1 ---------- */
  function isIncyCryptLink(value) { return /^incy:\/\/crypt\d*\//i.test(String(value || "").trim()); }
  function decryptIncyPayload(payload, mode) {
    if (String(mode).toLowerCase() !== "crypt1") throw new Error(`INCY: версия ${mode} не поддерживается (только crypt1).`);
    const cleaned = String(payload || "").replace(/\/+$/, "").trim();
    if (cleaned.length > 65536) throw new Error("INCY: ссылка слишком длинная.");
    const wire = b64Bytes(cleaned);
    if (wire.length < 29) throw new Error("INCY: слишком короткая ссылка.");
    const plain = aesGcmOpen(INCY_KEY, wire.subarray(0, 12), wire.subarray(12));
    let obj;
    try { obj = JSON.parse(utf8(plain)); } catch { throw new Error("INCY: расшифрованная ссылка повреждена."); }
    const url = obj && typeof obj.url === "string" ? obj.url.trim() : "";
    if (!url) throw new Error("INCY: в расшифрованной ссылке нет поля url.");
    return url;
  }

  /* ---------- wrappers and links embedded in HTTP(S) URLs ---------- */
  function looksLikeSchemeLink(text) { return /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(text); }
  function startsWithCI(text, prefix) { return text.toLowerCase().startsWith(prefix.toLowerCase()); }
  function percentDecode(text) {
    try { return decodeURIComponent(text); }
    catch { return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, run => { try { return decodeURIComponent(run); } catch { return run; } }); }
  }
  function unwrapWrapperTail(tail, inlineBase64) {
    let rest = tail.trim();
    if (!rest) return null;
    if (rest.includes("%")) {
      const decoded = percentDecode(rest);
      if (decoded) rest = decoded.trim();
    }
    if (!rest) return null;
    if (looksLikeSchemeLink(rest)) return rest;
    const decoded = decodeBase64Text(rest);
    if (decoded && looksLikeSchemeLink(decoded.trim())) return decoded.trim();
    return inlineBase64 ? rest : null;
  }
  function findScheme(text, scheme) {
    const lower = text.toLowerCase();
    let pos = 0;
    for (;;) {
      const at = lower.indexOf(scheme, pos);
      if (at < 0) return -1;
      const rest = at + scheme.length;
      if (lower.startsWith("://", rest) || lower.startsWith("%3a", rest)) return at;
      pos = at + 1;
    }
  }
  function carveLink(text, start) {
    let end = start;
    while (end < text.length) {
      const code = text.charCodeAt(end);
      if (code < 0x21 || code > 0x7e || " &#\"'`<>\\|^{}[]".includes(text[end])) break;
      end++;
    }
    return text.slice(start, end);
  }
  function extractEmbeddedDepth(raw, scheme, accept, depth = 0) {
    const text = raw.trim();
    if (!text || !/^https?:\/\//i.test(text)) return null;
    const start = findScheme(text, scheme);
    if (start < 0) {
      if (depth < 2 && text.toLowerCase().includes(`${scheme}%`)) {
        const once = percentDecode(text);
        if (once !== text) return extractEmbeddedDepth(once, scheme, accept, depth + 1);
      }
      return null;
    }
    let decoded = percentDecode(carveLink(text, start)).trim();
    let guard = 0;
    while (guard < 2 && decoded.toLowerCase().startsWith(`${scheme}%`)) {
      const next = percentDecode(decoded).trim();
      if (next === decoded) break;
      decoded = next;
      guard++;
    }
    if (decoded === text || !startsWithCI(decoded, `${scheme}://`) || !accept(decoded)) return null;
    return decoded;
  }
  function extractEmbeddedLink(text) {
    if (!/^https?:\/\//i.test(text)) return null;
    const found = extractEmbeddedDepth(text, "happ", v => v.length > "happ://".length) ||
      extractEmbeddedDepth(text, "v2raytun", v => v.length > "v2raytun://".length) ||
      extractEmbeddedDepth(text, "incy", v => /^incy:\/\/(?:add|import|crypt\d*)\/.+/i.test(v));
    return found || null;
  }
  function unwrapOnce(s) {
    const l = s.toLowerCase();
    if (l.startsWith("happ://add/")) return unwrapWrapperTail(s.slice("happ://add/".length), true);
    if (l.startsWith("v2raytun://import/")) return unwrapWrapperTail(s.slice("v2raytun://import/".length), true);
    if (l.startsWith("v2raytun://add/")) return unwrapWrapperTail(s.slice("v2raytun://add/".length), true);
    if (l.startsWith("incy://add/")) return unwrapWrapperTail(s.slice("incy://add/".length), false);
    if (l.startsWith("incy://import/")) return unwrapWrapperTail(s.slice("incy://import/".length), false);
    return extractEmbeddedLink(s);
  }
  function decryptOnce(s) {
    const h = parseInput(s);
    if (h) {
      if (h.mode === null) throw new Error(`Happ: версия ${h.name} не поддерживается.`);
      return h.mode === 4 ? decryptCrypt5(h.payload) : decryptCryptRsa(h.mode, h.payload);
    }
    if (startsWithCI(s, "v2raytun://crypt/")) return decryptV2Payload(s.slice("v2raytun://crypt/".length));
    const incy = /^incy:\/\/(crypt\d*)\/([\s\S]*)$/i.exec(s);
    if (incy) return decryptIncyPayload(incy[2], incy[1]);
    return null;
  }
  function nextLink(s) { return unwrapOnce(s) ?? decryptOnce(s); }

  /* Resolves arbitrary nested wrappers and encrypted links. Plain input is returned trimmed. */
  function resolveLink(value) {
    let cur = String(value ?? "").trim();
    if (cur.length > MAX_INPUT) throw new Error("Ссылка слишком длинная.");
    for (let i = 0; i < 8; i++) {
      const next = nextLink(cur);
      if (next === null || next === cur) return cur;
      cur = next.trim();
      if (!cur) throw new Error("Ссылка расшифрована в пустой текст.");
      if (cur.length > MAX_INPUT) throw new Error("Ссылка слишком длинная.");
    }
    const extra = nextLink(cur);
    if (extra !== null && extra !== cur) throw new Error("Слишком много вложенных ссылок.");
    return cur;
  }

  /* Only strips wrappers / extracts embedded links, without decrypting. */
  function unwrapLink(value) {
    let cur = String(value ?? "").trim();
    if (cur.length > MAX_INPUT) throw new Error("Ссылка слишком длинная.");
    for (let i = 0; i < 8; i++) {
      const next = unwrapOnce(cur);
      if (next === null || next === cur) break;
      cur = next.trim();
      if (!cur) throw new Error("Ссылка пустая.");
    }
    return cur;
  }

  /* Backwards-compatible name: decrypt/resolve any recognized Happ, v2RayTun or INCY deep link. */
  function decrypt(value) {
    const input = String(value ?? "").trim();
    const next = nextLink(input);
    if (next === null || next === input) throw new Error("Ссылка не распознана как зашифрованная Happ / v2RayTun / INCY.");
    return resolveLink(input);
  }

  root.FoxTunnelHapp = {
    resolveLink, decrypt, parseInput, isHappLink, isV2Link, isIncyCryptLink, unwrapLink,
    _internal: {
      chachaBlock, poly1305, chachaPolyDecrypt, parsePrivateKey, rsaDecryptBlock, b64Bytes, aesGcmOpen,
      decryptCrypt5, decryptCrypt5Body, decryptCryptRsa, decryptV2Payload, decryptIncyPayload, keySize,
      extractEmbeddedDepth, percentDecode, findScheme, carveLink, extractEmbeddedLink, unwrapOnce, nextLink
    }
  };
  if (typeof module !== "undefined") module.exports = root.FoxTunnelHapp;
})(globalThis);
