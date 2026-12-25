"use strict";
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const Happ = require("../extension/happ.js");
const FoxTunnel = require("../extension/lib.js");
const vectors = require("./decrypt_vectors.json");
const I = Happ._internal;

function test(name, fn) {
  try { fn(); console.log(`PASS ${name}`); }
  catch (err) { console.error(`FAIL ${name}: ${err.stack || err.message}`); process.exitCode = 1; }
}
const hex = b => Buffer.from(b).toString("hex");
const unhex = s => new Uint8Array(Buffer.from(s, "hex"));
const b64 = text => Buffer.from(text, "utf8").toString("base64");
const b64url = text => Buffer.from(text, "utf8").toString("base64url");

test("decoder and bundled keys load before background/options scripts", () => {
  const root = path.join(__dirname, "..", "extension");
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
  const bg = manifest.background.scripts;
  assert.ok(bg.indexOf("lib.js") < bg.indexOf("happ-keys.js"));
  assert.ok(bg.indexOf("happ-keys.js") < bg.indexOf("happ.js"));
  assert.ok(bg.indexOf("happ.js") < bg.indexOf("background.js"));
  const html = fs.readFileSync(path.join(root, "options.html"), "utf8");
  assert.ok(html.indexOf('src="lib.js"') < html.indexOf('src="happ-keys.js"'));
  assert.ok(html.indexOf('src="happ-keys.js"') < html.indexOf('src="happ.js"'));
  assert.ok(html.indexOf('src="happ.js"') < html.indexOf('src="options.js"'));
});

// RFC 8439 section 2.3.2: ChaCha20 block function test vector.
test("ChaCha20 block matches RFC 8439 2.3.2", () => {
  const key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  const nonce = unhex("000000090000004a00000000");
  const out = I.chachaBlock(key, 1, nonce);
  assert.equal(hex(out).slice(0, 64), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e");
});

// RFC 8439 section 2.5.2: Poly1305 test vector.
test("Poly1305 matches RFC 8439 2.5.2", () => {
  const key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  const msg = new TextEncoder().encode("Cryptographic Forum Research Group");
  assert.equal(hex(I.poly1305(key, msg)), "a8061dc1305136c6c22b8baf0c0127a9");
});

test("ChaCha20-Poly1305 opens a ciphertext produced by Node crypto", () => {
  const key = Buffer.alloc(32, 7), nonce = Buffer.alloc(12, 3);
  const plain = Buffer.from("hello world, chacha test ".repeat(10));
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  const sealed = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  const opened = I.chachaPolyDecrypt(new Uint8Array(key), new Uint8Array(nonce), new Uint8Array(sealed));
  assert.equal(Buffer.from(opened).toString(), plain.toString());
  sealed[0] ^= 1;
  assert.throws(() => I.chachaPolyDecrypt(new Uint8Array(key), new Uint8Array(nonce), new Uint8Array(sealed)), /Poly1305/);
});

test("Happ crypt..crypt5 decrypts hpwnr-generated links, including multiline RSA blocks", () => {
  for (const { mode, link } of vectors.happ) {
    assert.equal(Happ.resolveLink(link), vectors.url, mode);
  }
  for (const { mode, link } of vectors.longHapp) {
    assert.equal(Happ.resolveLink(link), vectors.longUrl, `long ${mode}`);
  }
  assert.match(vectors.happ.find(v => v.mode === "crypt5old").link, /^happ:\/\/crypt5\//);
});

test("v2RayTun crypt links decrypt with all three bundled keys", () => {
  for (const { key, link } of vectors.v2) {
    assert.equal(Happ.resolveLink(link), vectors.url, key);
  }
});

test("INCY crypt1 opens the AES-256-GCM JSON payload", () => {
  assert.equal(Happ.resolveLink(vectors.incy.link), vectors.incy.url);
  assert.equal(Happ.resolveLink("  " + vectors.incy.link.replace(/^incy:\/\/crypt1\//i, "INCY://CRYPT1/") + "/  "), vectors.incy.url);
});

test("Happ and v2RayTun add/import wrappers accept plain, percent-encoded and base64 links", () => {
  const url = vectors.url;
  assert.equal(Happ.resolveLink(`happ://add/${url}`), url);
  assert.equal(Happ.resolveLink(`HAPP://ADD/${encodeURIComponent(url)}`), url);
  assert.equal(Happ.resolveLink(`happ://add/${b64(url)}`), url);
  assert.equal(Happ.resolveLink(`happ://add/${b64url(url)}`), url);
  assert.equal(Happ.resolveLink(`v2raytun://import/${url}`), url);
  assert.equal(Happ.resolveLink(`v2raytun://import/${encodeURIComponent(url)}`), url);
  assert.equal(Happ.resolveLink(`v2raytun://add/${b64(url)}`), url);
});

test("INCY add/import wrappers unwrap URLs and node lists", () => {
  const url = vectors.url;
  assert.equal(Happ.resolveLink(`incy://add/${url}`), url);
  assert.equal(Happ.resolveLink(`INCY://ADD/${encodeURIComponent(url)}`), url);
  assert.equal(Happ.resolveLink(`incy://import/${b64(url)}`), url);
  assert.equal(Happ.resolveLink(`incy://import/${b64url(url)}`), url);
  const list = "vless://00000000-0000-4000-8000-000000000001@one.example:443#Первый\ntrojan://pass@two.example:443#Второй";
  assert.equal(Happ.resolveLink(`incy://import/${b64(list)}`), list);
  assert.equal(Happ.resolveLink(`incy://add/${encodeURIComponent(list)}`), list);
});

test("wrappers compose: INCY -> Happ -> encrypted subscription", () => {
  const link = vectors.happ.find(v => v.mode === "crypt5").link;
  const happAdd = `happ://add/${encodeURIComponent(link)}`;
  assert.equal(Happ.resolveLink(`incy://add/${encodeURIComponent(happAdd)}`), vectors.url);
  assert.equal(Happ.resolveLink(`v2raytun://import/${encodeURIComponent(happAdd)}`), vectors.url);
});

test("links embedded in HTTP(S) URLs are extracted, including percent-encoded links", () => {
  const crypt = vectors.happ.find(v => v.mode === "crypt3").link;
  const raw = `https://landing.example/open?link=${crypt}&utm_source=test`;
  assert.equal(Happ.resolveLink(raw), vectors.url);
  assert.equal(Happ.resolveLink(`https://landing.example/open?link=${encodeURIComponent(crypt)}`), vectors.url);
  assert.equal(Happ.resolveLink(`https://landing.example/open?link=${encodeURIComponent(encodeURIComponent(crypt))}`), vectors.url);
  const v2Import = `v2raytun://import/${encodeURIComponent(vectors.url)}`;
  assert.equal(Happ.resolveLink(`https://landing.example/go?u=${encodeURIComponent(v2Import)}`), vectors.url);
  const incy = `incy://add/${encodeURIComponent(vectors.url)}`;
  assert.equal(Happ.resolveLink(`https://landing.example/go?u=${encodeURIComponent(incy)}`), vectors.url);
  assert.equal(Happ.resolveLink(`https://landing.example/go?u=${vectors.incy.link}`), vectors.incy.url);
});

test("plain URLs and node links are returned unchanged; unwrapLink does not decrypt", () => {
  assert.equal(Happ.resolveLink("  https://example.com/plain  "), "https://example.com/plain");
  const vless = "vless://00000000-0000-4000-8000-000000000001@example.com:443#Name";
  assert.equal(Happ.resolveLink(vless), vless);
  assert.equal(Happ.unwrapLink(vectors.happ[0].link), vectors.happ[0].link);
  assert.equal(Happ.unwrapLink(`happ://add/${encodeURIComponent(vectors.url)}`), vectors.url);
  assert.throws(() => Happ.decrypt("https://example.com/plain"), /не распознана/);
});

test("malformed, corrupted and unsupported encrypted links fail loudly", () => {
  assert.throws(() => Happ.resolveLink("happ://crypt6/AAAA"), /не поддерживается/);
  assert.throws(() => Happ.resolveLink("happ://crypt4/AAAA"), /Happ:/);
  const crypt5 = vectors.happ.find(v => v.mode === "crypt5").link;
  const mid = Math.floor(crypt5.length / 2);
  const tampered = crypt5.slice(0, mid) + (crypt5[mid] === "A" ? "B" : "A") + crypt5.slice(mid + 1);
  assert.throws(() => Happ.resolveLink(tampered), /Happ:/);
  const v2 = vectors.v2[0].link;
  const v2bad = v2.slice(0, -3) + (v2.at(-3) === "A" ? "B" : "A") + v2.slice(-2);
  assert.throws(() => Happ.resolveLink(v2bad), /v2RayTun:/);
  assert.throws(() => Happ.resolveLink("incy://crypt2/AAAA"), /только crypt1/);
  assert.throws(() => Happ.resolveLink("incy://crypt1/AAAA"), /INCY:/);
  assert.throws(() => Happ.resolveLink(`incy://crypt1/${vectors.incy.link.split("/").at(-1).replace(/.$/, c => c === "A" ? "B" : "A")}`), /INCY:/);
  assert.equal(Happ.isHappLink(vectors.happ[0].link), true);
  assert.equal(Happ.isHappLink("vless://x"), false);
  assert.equal(Happ.isV2Link(vectors.v2[0].link), true);
  assert.equal(Happ.isIncyCryptLink(vectors.incy.link), true);
});

test("subscription URL helper accepts decrypted HTTPS links and rejects non-subscription payloads", () => {
  const decrypt = Happ.resolveLink;
  assert.equal(FoxTunnel.resolveSubscriptionUrl(vectors.url, decrypt), vectors.url);
  assert.equal(FoxTunnel.resolveSubscriptionUrl(vectors.happ[0].link, decrypt), vectors.url);
  assert.equal(FoxTunnel.resolveSubscriptionUrl(vectors.v2[0].link, decrypt), vectors.url);
  assert.equal(FoxTunnel.resolveSubscriptionUrl(vectors.incy.link, decrypt), vectors.incy.url);
  assert.equal(FoxTunnel.resolveSubscriptionUrl(`incy://add/${encodeURIComponent(vectors.url)}`, decrypt), vectors.url);
  assert.throws(() => FoxTunnel.resolveSubscriptionUrl("happ://add/" + b64("vless://00000000-0000-4000-8000-000000000001@example.com:443"), decrypt), /не содержит HTTPS/);
  assert.throws(() => FoxTunnel.resolveSubscriptionUrl(vectors.incy.link, value => value.replace("https:", "http:")), /HTTPS/);
  assert.throws(() => FoxTunnel.resolveSubscriptionUrl("happ://crypt6/AAAA", decrypt), /Не удалось расшифровать ссылку подписки/);
  assert.throws(() => FoxTunnel.resolveSubscriptionUrl("", decrypt), /Некорректный URL/);
});
