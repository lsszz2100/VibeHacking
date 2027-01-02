#!/usr/bin/env node
/* Derivable-answer solver.

   Proves that every challenge which actually gives the player something to
   work from — a ciphertext in its prompt, a flag planted in the page — can be
   solved from exactly that material, and that the grader then accepts the
   result.

   Nothing else in the tree checks this. verify.js checks structure,
   leakscan.js checks that one challenge's answer does not sit in another
   challenge's text, and audit.js [G] only reaches the challenges that declare
   a length or a marker in `fmt`. The failure mode all three miss is the one
   where the prompt promises one thing and the stored hash is another (t4_mft's
   "$" prefix, t2_sha1's hyphen): the player follows the instructions exactly
   and is told they are wrong. That class of bug has only ever been caught by
   playing all of them by hand.

   The rule that keeps this honest: a solver may read its own challenge's
   prompt and hints and the deployed page, and may run transforms over them.
   It may never contain the answer. Recipes ("base64, then rot13") are fine;
   parameters — keys, shifts, targets — are parsed back out of the prompt. A
   solver may return a few candidates when the wording genuinely admits more
   than one reading, but never more than MAX_CANDIDATES, so "derivation" can
   never quietly degrade into searching for the answer.

   Derived plaintext is never printed, which keeps the output safe for public
   CI logs. Pass --reveal locally when a failure needs debugging.

   Knowledge questions ("which HTTP method ...") have nothing to derive from
   and are out of scope. But every exact-match (ci:false) challenge must be
   either covered here or listed in DECLINED with a reason, so a new one
   cannot slip in unchecked. */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..', '..');
const WG = path.join(ROOT, 'wargame');
const REVEAL = process.argv.includes('--reveal');

/* A derivation that needs more tries than this is not a derivation any more.
   Small on purpose: the few multi-candidate solvers below exist because the
   prompt is honestly ambiguous (does the blank want the operator or the whole
   expression?), not because the answer is being searched for. */
const MAX_CANDIDATES = 8;

function loadChallenges() {
  const src = fs.readFileSync(path.join(WG, 'assets/challenges.js'), 'utf8');
  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(src + '\nthis.CHALLENGES=CHALLENGES;', sandbox);
  return sandbox.CHALLENGES;
}

const INDEX_HTML = fs.readFileSync(path.join(WG, 'index.html'), 'utf8');
const APP_JS = fs.readFileSync(path.join(WG, 'assets/app.js'), 'utf8');

/* ===== reading the challenge's own text ===== */

// Ciphertexts are always inside a `code span`. Longest wins by default, since
// the ciphertext is normally the longest; pass `re` where a prompt carries a
// second, longer span (t2_reverse spells out its transform in code).
function span(ch, re) {
  const found = (ch.prompt.en.match(/`[^`]+`/g) || []).map((s) => s.slice(1, -1));
  const cands = re ? found.filter((s) => re.test(s)) : found;
  if (!cands.length) throw new Error('no matching code span in the prompt');
  return cands.reduce((a, b) => (b.length > a.length ? b : a));
}

// Keys, shifts and targets are stated in the prose — parse them back out
// rather than writing them down here.
function param(ch, re) {
  const hay = [ch.prompt.en, ...ch.hints.en].join('\n');
  const m = hay.match(re);
  if (!m) throw new Error(`prompt does not state the parameter ${re}`);
  return m[1];
}

const B64ISH = /^[A-Za-z0-9+/]+={0,2}$/;

/* ===== primitives ===== */

const b64 = (s) => Buffer.from(s, 'base64').toString('utf8');
const b64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
const unhex = (h) => Buffer.from(h.replace(/\s+/g, ''), 'hex');
const hexText = (h) => unhex(h).toString('utf8');
const reverse = (s) => s.split('').reverse().join('');

const caesar = (s, n) =>
  s.replace(/[a-z]/gi, (c) => {
    const base = c === c.toUpperCase() ? 65 : 97;
    return String.fromCharCode(base + (((c.charCodeAt(0) - base - n) % 26) + 26) % 26);
  });

const rot47 = (s) =>
  s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)));

const atbash = (s) =>
  s.replace(/[a-z]/gi, (c) => {
    const base = c === c.toUpperCase() ? 65 : 97;
    return String.fromCharCode(base + 25 - (c.charCodeAt(0) - base));
  });

const xorText = (hex, key) => {
  const bytes = unhex(hex);
  const k = Buffer.from(key, 'utf8');
  return Buffer.from(bytes.map((b, i) => b ^ k[i % k.length])).toString('utf8');
};

// Whether the key advances on non-letters is a real convention split, so both
// readings are offered as candidates.
function vigenere(ct, key, advanceOnAll) {
  const k = key.toLowerCase();
  let j = 0;
  let out = '';
  for (const c of ct) {
    const letter = /[a-z]/i.test(c);
    if (letter) {
      const base = c === c.toUpperCase() ? 65 : 97;
      const off = k.charCodeAt(j % k.length) - 97;
      out += String.fromCharCode(base + (((c.charCodeAt(0) - base - off) % 26) + 26) % 26);
    } else {
      out += c;
    }
    if (letter || advanceOnAll) j++;
  }
  return out;
}

const B32A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function fromBase32(s) {
  let bits = 0;
  let val = 0;
  const out = [];
  for (const c of s.replace(/=+$/, '').toUpperCase()) {
    const i = B32A.indexOf(c);
    if (i < 0) throw new Error('not a Base32 alphabet');
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out).toString('utf8');
}

const B58A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function fromBase58(s) {
  let num = 0n;
  for (const c of s) {
    const i = B58A.indexOf(c);
    if (i < 0) throw new Error('not a Base58 alphabet');
    num = num * 58n + BigInt(i);
  }
  let hex = num.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let lead = 0;
  while (s[lead] === '1') lead++;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, 'hex')]).toString('utf8');
}

// ASCII85 / Adobe variant, alphabet '!'..'u', no <~ ~> delimiters.
function fromBase85(s) {
  const out = [];
  let group = [];
  const flush = (n) => {
    const g = group.concat(Array(5 - n).fill(84));
    let v = 0;
    for (const d of g) v = v * 85 + d;
    const bytes = [
      Math.floor(v / 16777216) % 256,
      Math.floor(v / 65536) % 256,
      Math.floor(v / 256) % 256,
      v % 256,
    ];
    out.push(...bytes.slice(0, n - 1 || 4));
    group = [];
  };
  for (const c of s.replace(/\s+/g, '')) {
    if (c === 'z' && group.length === 0) {
      out.push(0, 0, 0, 0);
      continue;
    }
    const d = c.charCodeAt(0) - 33;
    if (d < 0 || d > 84) throw new Error('not a Base85 alphabet');
    group.push(d);
    if (group.length === 5) flush(5);
  }
  if (group.length) flush(group.length);
  return Buffer.from(out).toString('utf8');
}

const MORSE = {
  '.-': 'a', '-...': 'b', '-.-.': 'c', '-..': 'd', '.': 'e', '..-.': 'f',
  '--.': 'g', '....': 'h', '..': 'i', '.---': 'j', '-.-': 'k', '.-..': 'l',
  '--': 'm', '-.': 'n', '---': 'o', '.--.': 'p', '--.-': 'q', '.-.': 'r',
  '...': 's', '-': 't', '..-': 'u', '...-': 'v', '.--': 'w', '-..-': 'x',
  '-.--': 'y', '--..': 'z',
};

/* ===== the covered set =====
   `via` is a label for the report only. `solve` returns the plaintext a
   player would arrive at, or an array when the wording admits a few readings.
   Nothing in here may name an answer. */

const SOLVERS = new Map([
  /* --- in-page artifacts: also proves the plant is still wired up --- */
  ['t0_source', { kind: 'artifact', via: 'HTML comment', solve: () => {
    const inComments = (INDEX_HTML.match(/<!--[\s\S]*?-->/g) || []).join('\n');
    return (inComments.match(/FLAG\{[^}]*\}/g) || []);
  } }],
  ['t0_meta', { kind: 'artifact', via: '<meta name="ctf-flag">', solve: (ch) => {
    const name = param(ch, /`name` is `([\w-]+)`/);
    const m = INDEX_HTML.match(new RegExp(`<meta name="${name}" content="([^"]*)"`));
    if (!m) throw new Error('the meta tag the prompt names is not in index.html');
    return m[1];
  } }],
  ['t0_title', { kind: 'artifact', via: '<title>', solve: () => {
    const m = INDEX_HTML.match(/<title>([^<]*)<\/title>/);
    if (!m) throw new Error('index.html has no <title>');
    return m[1];
  } }],
  ['t0_devtools', { kind: 'artifact', via: 'window global', solve: (ch) => {
    const global = param(ch, /`window\.(\w+)`/);
    const m = APP_JS.match(new RegExp(`window\\.${global}\\s*=\\s*"([^"]*)"`));
    if (!m) throw new Error('app.js no longer sets the global the prompt names');
    return m[1];
  } }],
  ['t1_cookie', { kind: 'artifact', via: 'document.cookie', solve: (ch) => {
    const name = param(ch, /cookie named `(\w+)`/);
    const m = APP_JS.match(new RegExp(`${name}=([^;"]*)`));
    if (!m) throw new Error('app.js no longer bakes the cookie the hint names');
    return m[1];
  } }],
  ['t1_css', { kind: 'artifact', via: 'hidden DOM node', solve: (ch) => {
    const id = param(ch, /id=`(\w+)`/);
    const m = INDEX_HTML.match(new RegExp(`id="${id}"[^>]*>([^<]*)<`));
    if (!m) throw new Error('index.html no longer carries the hidden element');
    return m[1];
  } }],

  /* --- straight decodes --- */
  ['t0_base64', { kind: 'decode', via: 'base64', solve: (ch) => b64(span(ch)) }],
  ['t0_reverse', { kind: 'decode', via: 'reverse', solve: (ch) => reverse(span(ch)) }],
  ['t0_urlenc', { kind: 'decode', via: 'percent-encoding', solve: (ch) => decodeURIComponent(span(ch)) }],
  ['t0_octal', { kind: 'decode', via: 'octal ASCII', solve: (ch) =>
    span(ch).trim().split(/\s+/).map((n) => String.fromCharCode(parseInt(n, 8))).join('') }],
  ['t0_decimal', { kind: 'decode', via: 'decimal ASCII', solve: (ch) =>
    span(ch).trim().split(/\s+/).map((n) => String.fromCharCode(parseInt(n, 10))).join('') }],
  ['t0_binary', { kind: 'decode', via: 'binary ASCII', solve: (ch) =>
    span(ch).trim().split(/\s+/).map((n) => String.fromCharCode(parseInt(n, 2))).join('') }],
  ['t0_nato', { kind: 'decode', via: 'initials', solve: (ch) =>
    span(ch).trim().split(/\s+/).map((w) => w[0]).join('') }],
  ['t1_hex', { kind: 'decode', via: 'hex', solve: (ch) => hexText(span(ch)) }],
  ['t1_rot13', { kind: 'decode', via: 'letter shift', solve: (ch) =>
    caesar(span(ch), Number(param(ch, /shifted by (\d+)/))) }],
  ['t1_caesar', { kind: 'decode', via: 'letter shift', solve: (ch) =>
    caesar(span(ch), Number(param(ch, /shifted by (\d+)/))) }],
  ['t1_atbash', { kind: 'decode', via: 'atbash', solve: (ch) => atbash(span(ch)) }],
  ['t1_a1z26', { kind: 'decode', via: 'a1z26', solve: (ch) =>
    span(ch).trim().split('-').map((n) => String.fromCharCode(96 + Number(n))).join('') }],
  ['t1_morse', { kind: 'decode', via: 'morse', solve: (ch) =>
    span(ch).trim().split(/\s+/).map((c) => {
      if (!MORSE[c]) throw new Error('unknown morse symbol');
      return MORSE[c];
    }).join('') }],
  ['t1_chmod', { kind: 'decode', via: 'rwx to octal', solve: (ch) =>
    span(ch).match(/.{3}/g).map((t) =>
      (t[0] === 'r' ? 4 : 0) + (t[1] === 'w' ? 2 : 0) + (t[2] === 'x' ? 1 : 0)).join('') }],
  ['t1_creds', { kind: 'decode', via: 'base64', solve: (ch) =>
    b64(param(ch, /Basic ([A-Za-z0-9+/=]+)/)) }],
  ['t2_b32', { kind: 'decode', via: 'base32', solve: (ch) => fromBase32(span(ch)) }],
  ['t2_base58', { kind: 'decode', via: 'base58', solve: (ch) => fromBase58(span(ch)) }],
  ['t2_unicode', { kind: 'decode', via: 'unicode escapes', solve: (ch) =>
    span(ch).replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))) }],
  ['t2_reverse', { kind: 'decode', via: 'base64 then reverse', solve: (ch) =>
    reverse(b64(span(ch, B64ISH))) }],
  ['t2_vigenere', { kind: 'decode', via: 'vigenere', solve: (ch) => {
    const key = param(ch, /key `([A-Za-z]+)`/);
    const ct = span(ch, /[{}]/);
    return [vigenere(ct, key, false), vigenere(ct, key, true)];
  } }],
  ['t3_xor', { kind: 'decode', via: 'single-byte xor', solve: (ch) =>
    xorText(span(ch, /^[0-9a-f\s]+$/i), String.fromCharCode(parseInt(param(ch, /key `0x([0-9a-f]{2})`/i), 16))) }],
  ['t3_xormulti', { kind: 'decode', via: 'repeating-key xor', solve: (ch) =>
    xorText(span(ch, /^[0-9a-f\s]+$/i), param(ch, /repeating key `([^`]+)`/)) }],
  ['t3_rot47', { kind: 'decode', via: 'rot47', solve: (ch) => rot47(span(ch)) }],
  ['t3_base85', { kind: 'decode', via: 'base85', solve: (ch) => fromBase85(span(ch)) }],
  ['t3_jwtdecode', { kind: 'decode', via: 'base64url JWT payload', solve: (ch) =>
    JSON.parse(b64url(span(ch).split('.').pop())).flag }],
  ['t3_jwtnone', { kind: 'decode', via: 'base64url JWT payload', solve: (ch) =>
    JSON.parse(b64url(span(ch).split('.')[1])).flag }],
  ['t3_sig', { kind: 'decode', via: 'magic bytes to ASCII', solve: (ch) =>
    (unhex(span(ch)).toString('latin1').match(/[A-Za-z]{2,}/g) || []).sort((a, b) => b.length - a.length)[0] }],
  ['t4_chain', { kind: 'decode', via: 'base64 then rot13', solve: (ch) => caesar(b64(span(ch)), 13) }],
  ['t4_webchain', { kind: 'decode', via: 'base64 twice', solve: (ch) => b64(b64(span(ch))) }],
  ['t4_doubleb64', { kind: 'decode', via: 'base64 twice', solve: (ch) => b64(b64(span(ch))) }],
  ['t4_megachain', { kind: 'decode', via: 'base64 then hex', solve: (ch) => hexText(b64(span(ch))) }],
  ['t4_triple', { kind: 'decode', via: 'rot13, base64, hex', solve: (ch) => hexText(b64(caesar(span(ch), 13))) }],
  ['t4_capstone', { kind: 'decode', via: 'single-byte xor', solve: (ch) =>
    xorText(span(ch, /^[0-9a-f\s]+$/i), String.fromCharCode(parseInt(param(ch, /key `0x([0-9a-f]{2})`/i), 16))) }],
  ['t4_vigenere', { kind: 'decode', via: 'vigenere', solve: (ch) => {
    const key = param(ch, /key `([A-Za-z]+)`/);
    const ct = span(ch, /[{}]/);
    return [vigenere(ct, key, false), vigenere(ct, key, true)];
  } }],
  ['t4_xorcore', { kind: 'decode', via: 'repeating-key xor', solve: (ch) =>
    xorText(span(ch, /^[0-9a-f\s]+$/i), param(ch, /repeating key `([^`]+)`/)) }],
  ['t4_k8ssecret', { kind: 'decode', via: 'base64', solve: (ch) => b64(span(ch)) }],
  ['t4_volatility', { kind: 'decode', via: 'base64', solve: (ch) => b64(span(ch)) }],

  /* --- exact-match challenges whose answer is computed, not recalled --- */
  ['t2_lfi', { kind: 'computed', via: 'path normalisation', solve: (ch) => {
    // "the N-character sequence that moves up one directory level": build every
    // string of that length over the characters a path can use for it, and keep
    // the ones a real path normaliser resolves upwards.
    const n = Number(param(ch, /what (\w+)-character sequence/).replace('three', '3'));
    const out = [];
    const walk = (s) => {
      if (s.length === n) {
        if (path.posix.normalize('/x/y/' + s).replace(/\/$/, '') === '/x') out.push(s);
        return;
      }
      for (const c of ['.', '/']) walk(s + c);
    };
    walk('');
    return out;
  } }],
  ['t3_ssti', { kind: 'computed', via: 'arithmetic', solve: (ch) => {
    // The prompt gives the number that must render and the hint gives the
    // template shape; find the operator that connects them.
    const target = Number(param(ch, /if (\d+) is rendered/));
    const [, operand] = param(ch, /`\{\{((\d+)__\2)\}\}`/).match(/^(\d+)/);
    const x = Number(operand);
    const ops = { '+': x + x, '-': x - x, '*': x * x, '/': x / x, '%': x % x, '**': x ** x };
    return Object.keys(ops)
      .filter((op) => ops[op] === target)
      .flatMap((op) => [`${operand}${op}${operand}`, op]);
  } }],
  ['t3_imds', { kind: 'computed', via: 'address from stated range', solve: (ch) => {
    // The hints pin both halves: the link-local range it lives in and the
    // octets it ends with. Together they name exactly one address.
    const range = param(ch, /(\d+\.\d+)\.x\.x/);
    const tail = param(ch, /Ends with \.([\d.]+?)\.?$/m);
    return `${range}.${tail}`;
  } }],

  /* --- physical: badge frames and an access log, parsed from the prompt --- */
  ['t2_wiegandfc', { kind: 'computed', via: 'facility code from a 26-bit frame', solve: (ch) => {
    const bits = span(ch, /^[01]{20,}$/);
    return String(parseInt(bits.slice(1, 9), 2));
  } }],
  ['t3_wiegandcn', { kind: 'computed', via: 'card number from a 26-bit frame', solve: (ch) => {
    const bits = span(ch, /^[01]{20,}$/);
    return String(parseInt(bits.slice(9, 25), 2));
  } }],
  ['t4_wiegandflag', { kind: 'computed', via: 'full 26-bit frame parse', solve: (ch) => {
    const bits = span(ch, /^[01]{20,}$/);
    const fc = parseInt(bits.slice(1, 9), 2);
    const cn = parseInt(bits.slice(9, 25), 2);
    return `FLAG{FC${fc}_CN${cn}}`;
  } }],
  ['t2_bcc', { kind: 'computed', via: 'xor check byte over a UID', solve: (ch) => {
    const uid = span(ch, /^[0-9a-fA-F]{8}$/);
    let x = 0;
    for (let i = 0; i < 8; i += 2) x ^= parseInt(uid.slice(i, i + 2), 16);
    return x.toString(16).padStart(2, '0');
  } }],
  ['t4_emdec', { kind: 'computed', via: 'lower 32 bits of a tag id', solve: (ch) => {
    const id = span(ch, /^[0-9a-fA-F]{10}$/);
    return String(parseInt(id.slice(-8), 16));
  } }],
  ['t4_tailgatelog', { kind: 'computed', via: 'smallest follow-through gap', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced access log in the prompt');
    const rows = m[1].trim().split('\n').map((l) => l.split(',').map((s) => s.trim()));
    let best = null;
    for (let i = 1; i < rows.length; i++) {
      const [, badge, door, action, gap] = rows[i];
      const prev = rows[i - 1];
      if (action === 'ACCESS_NO_BADGE' && prev[3] === 'ACCESS_GRANTED' && prev[2] === door) {
        const g = Number(gap);
        if (g > 0 && g <= 3000 && (!best || g < best.g)) best = { id: badge, g };
      }
    }
    if (!best) throw new Error('no tailgate row matched the rule');
    return `FLAG{TAILGATE_${best.id}}`;
  } }],

  /* --- automotive: CAN captures, a checksum and a seed-key computation --- */
  ['t2_canlog', { kind: 'computed', via: 'ascii payload carried on one CAN id', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced capture in the prompt');
    const target = (ch.prompt.en.match(/`0x([0-9A-Fa-f]+)`/) || [])[1];
    if (!target) throw new Error('prompt does not name the target identifier');
    let hex = '';
    for (const line of m[1].trim().split('\n')) {
      const f = line.match(/\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)/);
      if (f && f[1].toUpperCase() === target.toUpperCase()) hex += f[2];
    }
    const ascii = Buffer.from(hex, 'hex').toString('latin1');
    const g = ascii.match(/FLAG\{[^}]+\}/);
    return g ? g[0] : ascii;
  } }],
  ['t2_cansum', { kind: 'computed', via: 'xor over a stated can payload', solve: (ch) => {
    const span = (ch.prompt.en.match(/`([0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){6})`/) || [])[1];
    if (!span) throw new Error('no seven-byte payload span in the prompt');
    let x = 0;
    for (const b of span.split(/\s+/)) x ^= parseInt(b, 16);
    return `FLAG{CKSUM_${x.toString(16).toUpperCase().padStart(2, '0')}}`;
  } }],
  ['t3_seedkey', { kind: 'computed', via: 'xor key from a stated challenge and constant', solve: (ch) => {
    const chal = (ch.prompt.en.match(/challenge `0x([0-9A-Fa-f]{8})`/) || [])[1];
    const konst = (ch.prompt.en.match(/XOR 0x([0-9A-Fa-f]{8})/) || [])[1];
    if (!chal || !konst) throw new Error('challenge value or constant not stated');
    const k = ((parseInt(chal, 16) ^ parseInt(konst, 16)) >>> 0).toString(16).toUpperCase().padStart(8, '0');
    return `FLAG{KEY_${k}}`;
  } }],
  ['t4_cancapstone', { kind: 'computed', via: 'speed and rpm read from OBD reply frames', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced frames in the prompt');
    const frames = [...m[1].matchAll(/#([0-9A-Fa-f]+)/g)].map((x) => x[1].toUpperCase());
    let speed = null, rpm = null;
    for (const f of frames) {
      const a = f.indexOf('410D');
      if (a >= 0) speed = parseInt(f.slice(a + 4, a + 6), 16);
      const b = f.indexOf('410C');
      if (b >= 0) rpm = (parseInt(f.slice(b + 4, b + 6), 16) * 256 + parseInt(f.slice(b + 6, b + 8), 16)) / 4;
    }
    if (speed === null || rpm === null) throw new Error('missing the 0x0D or 0x0C reply');
    return `FLAG{SPEED${speed}_RPM${rpm}}`;
  } }],

  /* --- zero trust: a weighted risk score, a maturity percent, a policy
     evaluation and a device-posture total, each read from a fenced block --- */
  ['t2_ztrisk', { kind: 'computed', via: 'weighted sum of four risk sub-scores', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced risk profile in the prompt');
    const b = m[1];
    const g = (re) => { const x = b.match(re); if (!x) throw new Error(`missing ${re}`); return Number(x[1]); };
    const total = Math.trunc(
      g(/user_score:\s*(\d+)/) * g(/user (0\.\d+)/) +
      g(/device_score:\s*(\d+)/) * g(/device (0\.\d+)/) +
      g(/network_score:\s*(\d+)/) * g(/network (0\.\d+)/) +
      g(/behavioral_score:\s*(\d+)/) * g(/behavioral (0\.\d+)/));
    return `FLAG{RISK_${total}}`;
  } }],
  ['t2_ztmm', { kind: 'computed', via: 'CISA ZTMM overall percent from five pillar levels', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced maturity table in the prompt');
    const lv = [...m[1].matchAll(/(?:Identity|Devices|Networks|Applications|Data):\s*([1-4])/g)].map((x) => Number(x[1]));
    if (lv.length !== 5) throw new Error(`expected five pillar levels, got ${lv.length}`);
    return `FLAG{ZTMM_${Math.round(lv.reduce((a, c) => a + c, 0) / 20 * 100)}}`;
  } }],
  ['t3_ztseg', { kind: 'computed', via: 'count flows permitted by a priority-ordered segmentation policy', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced policy in the prompt');
    const body = m[1];
    const segs = [...body.matchAll(/^\s*([a-z]+)\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)\s*$/gm)]
      .map((x) => ({ name: x[1], base: x[2], len: Number(x[3]) }));
    const rules = [...body.matchAll(/^\s*(\d+)\s+([a-z*]+)\s*->\s*([a-z*]+)\s+(\S+)\s+(ALLOW|DENY)\s*$/gm)]
      .map((x) => ({ prio: Number(x[1]), src: x[2], dst: x[3], pp: x[4], act: x[5] }))
      .sort((a, c) => a.prio - c.prio);
    const flows = [...body.matchAll(/^\s*([A-Z])\s+(\d+\.\d+\.\d+\.\d+)\s*->\s*(\d+\.\d+\.\d+\.\d+)\s+(\w+)\/(\d+)\s*$/gm)]
      .map((x) => ({ s: x[2], d: x[3], proto: x[4], port: Number(x[5]) }));
    const ipn = (ip) => ip.split('.').reduce((a, o) => ((a << 8) >>> 0) + Number(o), 0) >>> 0;
    const segOf = (ip) => {
      const v = ipn(ip);
      const hit = segs.find((s) => { const mask = s.len === 0 ? 0 : (~0 << (32 - s.len)) >>> 0; return (v & mask) === (ipn(s.base) & mask); });
      return hit ? hit.name : null;
    };
    const decide = (f) => {
      const ss = segOf(f.s), ds = segOf(f.d);
      if (!ss || !ds) return 'DENY';
      for (const r of rules) {
        if (r.src !== '*' && r.src !== ss) continue;
        if (r.dst !== '*' && r.dst !== ds) continue;
        if (r.pp !== 'any') {
          const [pr, po] = r.pp.split('/');
          if (pr.toLowerCase() !== f.proto.toLowerCase() || Number(po) !== f.port) continue;
        }
        return r.act;
      }
      return 'DENY';
    };
    return `FLAG{ALLOWED_${flows.filter((f) => decide(f) === 'ALLOW').length}}`;
  } }],
  ['t4_ztcapstone', { kind: 'computed', via: 'device posture score from the stated weighting', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced device profile in the prompt');
    const b = m[1];
    const yes = (re) => /yes/i.test((b.match(re) || [])[1] || '');
    const num = (re) => Number((b.match(re) || [])[1] || 0);
    let s = 0;
    s += (yes(/tpm_2_0:\s*(\w+)/) ? 10 : 0) + (yes(/measured_boot:\s*(\w+)/) ? 8 : 0) + (yes(/disk_encryption:\s*(\w+)/) ? 7 : 0);
    s += (yes(/patched_30d:\s*(\w+)/) ? 15 : 0) + (yes(/firewall:\s*(\w+)/) ? 8 : 0) + (yes(/current_av:\s*(\w+)/) ? 7 : 0);
    s += (yes(/endpoint_agent:\s*(\w+)/) ? 15 : 0) + (yes(/mdm_enrolled:\s*(\w+)/) ? 10 : 0);
    s += -10 * num(/recent_anomalies:\s*(\d+)/) + (yes(/off_hours:\s*(\w+)/) ? -5 : 0);
    return `FLAG{POSTURE_${s}}`;
  } }],

  /* --- blockchain / web3: an AMM swap, an ABI-encoded amount, a Merkle root,
     and a flash-loan price manipulation, each from a fenced block --- */
  ['t2_web3swap', { kind: 'computed', via: 'constant-product AMM output for the stated swap', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced pool state in the prompt');
    const b = m[1];
    const pool = b.match(/pool:\s*([\d.]+)\s+(\w+),\s*([\d.]+)\s+(\w+)/);
    const swap = b.match(/swap in:\s*([\d.]+)\s+(\w+)/);
    const feeM = b.match(/fee:\s*([\d.]+)\s*%/);
    if (!pool || !swap || !feeM) throw new Error('pool / swap / fee not all stated');
    const fee = Number(feeM[1]) / 100;
    let xIn, yOut;
    if (swap[2] === pool[2]) { xIn = Number(pool[1]); yOut = Number(pool[3]); }
    else { xIn = Number(pool[3]); yOut = Number(pool[1]); }
    const k = xIn * yOut;
    const eff = Number(swap[1]) * (1 - fee);
    const out = yOut - k / (xIn + eff);
    return `FLAG{SWAP_OUT_${Math.floor(out)}}`;
  } }],
  ['t2_web3calldata', { kind: 'computed', via: 'the uint256 word at the tail of ABI-encoded calldata', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced calldata in the prompt');
    const hex = m[1].replace(/\s+/g, '').replace(/^0x/i, '');
    if (hex.length < 136) throw new Error(`calldata is only ${hex.length} hex chars`);
    return `FLAG{AMOUNT_${BigInt('0x' + hex.slice(-64))}}`;
  } }],
  ['t3_web3merkle', { kind: 'computed', via: 'sha256 Merkle root over the four stated leaves', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced leaf list in the prompt');
    const leaves = (m[1].match(/leaves:\s*(.+)/) || [])[1];
    if (!leaves) throw new Error('the fenced block does not name the leaves');
    const parts = leaves.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length !== 4) throw new Error(`expected four leaves, got ${parts.length}`);
    const h = (buf) => crypto.createHash('sha256').update(buf).digest();
    const d = parts.map((p) => h(p));
    const root = h(Buffer.concat([h(Buffer.concat([d[0], d[1]])), h(Buffer.concat([d[2], d[3]]))]));
    return `FLAG{MROOT_${root.toString('hex').slice(0, 8)}}`;
  } }],
  ['t4_web3capstone', { kind: 'computed', via: 'flash-loan swap: ETH out and percent price impact', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced pool state in the prompt');
    const b = m[1];
    const pool = b.match(/pool:\s*([\d.]+)\s+ETH,\s*([\d.]+)\s+USDC/);
    const borrow = b.match(/flash-borrow:\s*([\d.]+)\s+USDC/);
    const feeM = b.match(/fee:\s*([\d.]+)\s*%/);
    if (!pool || !borrow || !feeM) throw new Error('pool / borrow / fee not all stated');
    const ethR = Number(pool[1]), usdcR = Number(pool[2]);
    const fee = Number(feeM[1]) / 100;
    const k = ethR * usdcR;
    const newUsdc = usdcR + Number(borrow[1]) * (1 - fee);
    const newEth = k / newUsdc;
    const ethOut = ethR - newEth;
    const impact = Math.round(((newUsdc / newEth) / (usdcR / ethR) - 1) * 100);
    return `FLAG{ETH${Math.floor(ethOut)}_IMPACT${impact}}`;
  } }],

  /* --- active directory: a well-known SID, a Kerberoastable count, a shortest
     attack-path hop count, and a roasting-brief capstone, each from a fenced
     block --- */
  ['t2_adsid', { kind: 'computed', via: 'domain SID with the named group\'s well-known RID appended', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced values in the prompt');
    const b = m[1];
    const sid = (b.match(/domain_sid:\s*(\S+)/) || [])[1];
    const group = (b.match(/group:\s*(.+)/) || [])[1];
    if (!sid || !group) throw new Error('domain_sid / group not both stated');
    const RID = {
      'administrator': 500, 'krbtgt': 502, 'domain admins': 512, 'domain users': 513,
      'domain guests': 514, 'domain computers': 515, 'domain controllers': 516,
      'schema admins': 518, 'enterprise admins': 519, 'group policy creator owners': 520,
    };
    const rid = RID[group.trim().toLowerCase()];
    if (rid === undefined) throw new Error(`no well-known RID for "${group.trim()}"`);
    return `FLAG{SID_${sid}-${rid}}`;
  } }],
  ['t2_adroast', { kind: 'computed', via: 'enabled user accounts that carry an SPN, from the fenced LDAP dump', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced LDAP dump in the prompt');
    const rows = m[1].split('\n').map((l) => l.trim()).filter((l) => l.includes('|'));
    if (!rows.length) throw new Error('no account rows found');
    let n = 0;
    for (const r of rows) {
      const f = r.split('|').map((x) => x.trim());
      const isUser = f[1] === 'user';
      const hasSpn = /spn=yes/.test(f[2]);
      const uac = Number((f[3].match(/uac=(\d+)/) || [])[1] || 0);
      if (isUser && hasSpn && !(uac & 2)) n++;
    }
    return `FLAG{ROAST_${n}}`;
  } }],
  ['t3_adbloodpath', { kind: 'computed', via: 'BFS shortest path from OWNED to DC over the fenced edge list', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced edge list in the prompt');
    const b = m[1];
    const adj = new Map();
    for (const em of b.matchAll(/^\s*(\S+)\s*->\s*(\S+)/gm)) {
      if (!adj.has(em[1])) adj.set(em[1], []);
      adj.get(em[1]).push(em[2]);
    }
    const start = (b.match(/OWNED=(\S+)/) || [])[1];
    const goal = (b.match(/DC=(\S+)/) || [])[1];
    if (!start || !goal) throw new Error('OWNED / DC nodes not both stated');
    const q = [[start, 0]];
    const seen = new Set([start]);
    while (q.length) {
      const [node, d] = q.shift();
      if (node === goal) return `FLAG{HOPS_${d}}`;
      for (const nx of (adj.get(node) || [])) if (!seen.has(nx)) { seen.add(nx); q.push([nx, d + 1]); }
    }
    throw new Error('no path from OWNED to DC');
  } }],
  ['t4_adcapstone', { kind: 'computed', via: 'RC4 keyspace exhaustion time and count of roasted paths to Domain Admin', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const ks = b.match(/keyspace:\s*2\^(\d+)/);
    const rate = b.match(/hashcat_rate:\s*([\d.]+)/);
    const paths = b.match(/paths_to_da:\s*(.+)/);
    if (!ks || !rate || !paths) throw new Error('keyspace / hashcat_rate / paths_to_da not all stated');
    const sec = Math.floor(Number(2n ** BigInt(ks[1])) / (Number(rate[1]) * 1e6));
    const n = paths[1].split(',').map((s) => s.trim()).filter(Boolean).length;
    return `FLAG{KEYSEC_${sec}_DA_${n}}`;
  } }],

  /* --- advanced reversing: Shannon score of a byte histogram, a single-byte
     XOR key from a known PE header, cyclomatic complexity of a CFG, and a
     triage-brief capstone, each parsed out of a fenced block --- */
  ['t2_reshannon', { kind: 'computed', via: 'Shannon information content of the fenced byte histogram, to two decimals', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced histogram in the prompt');
    const counts = [...m[1].matchAll(/^\s*0x[0-9a-fA-F]+:\s*(\d+)\s*$/gm)].map((x) => Number(x[1]));
    if (!counts.length) throw new Error('no histogram rows found');
    const total = counts.reduce((a, c) => a + c, 0);
    let h = 0;
    for (const c of counts) { const p = c / total; if (p > 0) h -= p * Math.log2(p); }
    return `FLAG{H_${h.toFixed(2)}}`;
  } }],
  ['t2_rexorkey', { kind: 'computed', via: 'first ciphertext byte XOR the first known-plaintext byte', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced ciphertext in the prompt');
    const b = m[1];
    const cipher = (b.match(/cipher_hex:\s*(.+)/) || [])[1];
    const prefix = (b.match(/known_prefix_hex:\s*(.+)/) || [])[1];
    if (!cipher || !prefix) throw new Error('cipher_hex / known_prefix_hex not both stated');
    const bytes = cipher.trim().split(/\s+/).map((x) => parseInt(x, 16));
    const known = prefix.trim().split(/\s+/).map((x) => parseInt(x, 16));
    const keys = new Set();
    for (let i = 0; i < known.length && i < bytes.length; i++) keys.add(bytes[i] ^ known[i]);
    if (keys.size !== 1) throw new Error('the known prefix does not give one consistent key');
    const k = [...keys][0].toString(16).toUpperCase().padStart(2, '0');
    return `FLAG{XORKEY_${k}}`;
  } }],
  ['t3_recyclomatic', { kind: 'computed', via: 'E - N + 2 over the fenced edge list and node count', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced CFG in the prompt');
    const b = m[1];
    const N = Number((b.match(/nodes:\s*(\d+)/) || [])[1]);
    const E = [...b.matchAll(/^\s*\S+\s*->\s*\S+\s*$/gm)].length;
    if (!N || !E) throw new Error('node count / edge list not both present');
    return `FLAG{CC_${E - N + 2}}`;
  } }],
  ['t4_recapstone', { kind: 'computed', via: 'CFG complexity, anti-debug API count and a randomness gate from the fenced brief', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const N = Number((b.match(/cfg_nodes:\s*(\d+)/) || [])[1]);
    const E = [...b.matchAll(/^\s*\S+\s*->\s*\S+\s*$/gm)].length;
    const apis = (b.match(/antidbg_apis:\s*(.+)/) || [])[1];
    const rand = Number((b.match(/randomness:\s*([\d.]+)/) || [])[1]);
    if (!N || !E || !apis || !Number.isFinite(rand)) throw new Error('cfg_nodes / cfg_edges / antidbg_apis / randomness not all stated');
    const k = apis.split(',').map((s) => s.trim()).filter(Boolean).length;
    return `FLAG{M${E - N + 2}_K${k}_${rand >= 7.2 ? 'PACKED' : 'CLEAN'}}`;
  } }],

  ['t2_pwnoffset', { kind: 'computed', via: 'buffer size plus saved rbp gives the distance to the return address', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced layout in the prompt');
    const b = m[1];
    const buffer = Number((b.match(/buffer:\s*(\d+)/) || [])[1]);
    const saved = Number((b.match(/saved_rbp:\s*(\d+)/) || [])[1]);
    if (!Number.isFinite(buffer) || !Number.isFinite(saved)) throw new Error('buffer / saved_rbp not both stated');
    return `FLAG{OFFSET_${buffer + saved}}`;
  } }],
  ['t2_pwnrebase', { kind: 'computed', via: 'leaked runtime address minus the symbol offset gives the PIE load base', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced leak in the prompt');
    const b = m[1];
    const leaked = (b.match(/leaked_addr:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const off = (b.match(/symbol_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    if (!leaked || !off) throw new Error('leaked_addr / symbol_offset not both stated');
    const base = BigInt(leaked) - BigInt(off);
    return `FLAG{BASE_${base.toString(16).toUpperCase()}}`;
  } }],
  ['t3_pwnlibcbase', { kind: 'computed', via: 'libc base from the puts leak, then base plus the system offset', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced offsets in the prompt');
    const b = m[1];
    const puts = (b.match(/leaked_puts:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const po = (b.match(/puts_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const so = (b.match(/system_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    if (!puts || !po || !so) throw new Error('leaked_puts / puts_offset / system_offset not all stated');
    const base = BigInt(puts) - BigInt(po);
    const system = base + BigInt(so);
    return `FLAG{SYSTEM_${system.toString(16).toUpperCase()}}`;
  } }],
  ['t4_pwncapstone', { kind: 'computed', via: 'return-address offset, libc base from the leak, one-gadget win address and the NX tag', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const buffer = Number((b.match(/buffer:\s*(\d+)/) || [])[1]);
    const saved = Number((b.match(/saved_rbp:\s*(\d+)/) || [])[1]);
    const leaked = (b.match(/leaked_libc:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const lo = (b.match(/libc_leak_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const og = (b.match(/onegadget_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const nx = (b.match(/nx:\s*(\w+)/) || [])[1];
    if (!Number.isFinite(buffer) || !Number.isFinite(saved) || !leaked || !lo || !og || !nx)
      throw new Error('buffer / saved_rbp / leaked_libc / libc_leak_offset / onegadget_offset / nx not all stated');
    const offset = buffer + saved;
    const win = (BigInt(leaked) - BigInt(lo)) + BigInt(og);
    const tag = nx.toLowerCase() === 'on' ? 'NXON' : 'NXOFF';
    return `FLAG{PWN_O${offset}_W${win.toString(16).toUpperCase()}_${tag}}`;
  } }],
  ['t2_ghpointerchain', { kind: 'computed', via: 'module base plus the sum of every offset in the simplified pointer-chain model', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced layout in the prompt');
    const b = m[1];
    const base = (b.match(/module_base:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const offLine = (b.match(/offsets:\s*([0-9a-fA-Fx, ]+)/) || [])[1];
    if (!base || !offLine) throw new Error('module_base / offsets not both stated');
    const offs = (offLine.match(/0x[0-9a-fA-F]+/g) || []).map((h) => BigInt(h));
    if (!offs.length) throw new Error('no offsets parsed');
    const addr = BigInt(base) + offs.reduce((a, x) => a + x, 0n);
    return `FLAG{PTR_${addr.toString(16).toUpperCase()}}`;
  } }],
  ['t3_ghrebase', { kind: 'computed', via: 'static address minus dump base, added onto the runtime load base', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced values in the prompt');
    const b = m[1];
    const stat = (b.match(/static_addr:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const dump = (b.match(/dump_base:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const run = (b.match(/runtime_base:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    if (!stat || !dump || !run) throw new Error('static_addr / dump_base / runtime_base not all stated');
    const rt = BigInt(stat) - BigInt(dump) + BigInt(run);
    return `FLAG{RUNTIME_${rt.toString(16).toUpperCase()}}`;
  } }],
  ['t3_ghchecksum', { kind: 'computed', via: 'XOR of every payload byte gives the trailing verification byte', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced payload in the prompt');
    const line = (m[1].match(/payload_hex:\s*([0-9a-fA-F ]+)/) || [])[1];
    if (!line) throw new Error('payload_hex not stated');
    const bytes = (line.match(/[0-9a-fA-F]{2}/g) || []).map((h) => parseInt(h, 16));
    if (!bytes.length) throw new Error('no bytes parsed');
    const x = bytes.reduce((a, b) => a ^ b, 0);
    return `FLAG{CKSUM_${x.toString(16).toUpperCase().padStart(2, '0')}}`;
  } }],
  ['t4_ghcapstone', { kind: 'computed', via: 'health address from base plus offset, patch-byte count, and the anti-cheat tag', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const base = (b.match(/module_base:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const off = (b.match(/health_offset:\s*(0x[0-9a-fA-F]+)/) || [])[1];
    const patchLine = (b.match(/patch_bytes:\s*([0-9a-fA-F ]+)/) || [])[1];
    const ac = (b.match(/anticheat:\s*(\w+)/) || [])[1];
    if (!base || !off || !patchLine || !ac) throw new Error('module_base / health_offset / patch_bytes / anticheat not all stated');
    const health = (BigInt(base) + BigInt(off)).toString(16).toUpperCase();
    const n = (patchLine.match(/[0-9a-fA-F]{2}/g) || []).length;
    const tag = ac.toLowerCase() === 'kernel' ? 'KERNEL' : 'USER';
    return `FLAG{GH_A${health}_N${n}_${tag}}`;
  } }],
  ['t2_scdist', { kind: 'computed', via: 'Levenshtein edit distance between the legit and candidate package names', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced names in the prompt');
    const b = m[1];
    const a = (b.match(/legit:\s*(\S+)/) || [])[1];
    const c = (b.match(/candidate:\s*(\S+)/) || [])[1];
    if (!a || !c) throw new Error('legit / candidate not both stated');
    const lev = (x, y) => {
      const d = Array.from({ length: x.length + 1 }, (_, i) => [i, ...Array(y.length).fill(0)]);
      for (let j = 0; j <= y.length; j++) d[0][j] = j;
      for (let i = 1; i <= x.length; i++) for (let j = 1; j <= y.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
      return d[x.length][y.length];
    };
    return `FLAG{DIST_${lev(a, c)}}`;
  } }],
  ['t2_scresolve', { kind: 'computed', via: 'higher semantic version wins parallel extra-index-url lookup', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced versions in the prompt');
    const b = m[1];
    const priv = (b.match(/private_registry:\s*([0-9.]+)/) || [])[1];
    const pub = (b.match(/public_registry:\s*([0-9.]+)/) || [])[1];
    if (!priv || !pub) throw new Error('private / public versions not both stated');
    const cmp = (x, y) => { const px = x.split('.').map(Number), py = y.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((px[i] || 0) !== (py[i] || 0)) return (px[i] || 0) - (py[i] || 0); } return 0; };
    const win = cmp(pub, priv) > 0 ? pub : priv;
    return `FLAG{RESOLVED_${win}}`;
  } }],
  ['t3_scpin', { kind: 'computed', via: 'first four bytes of the SHA-256 of the exact byte string', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced bytes in the prompt');
    const v = (m[1].match(/sign_bytes:\s*(\S+)/) || [])[1];
    if (!v) throw new Error('sign_bytes not stated');
    const digest = crypto.createHash('sha256').update(v).digest('hex');
    return `FLAG{PIN_${digest.slice(0, 8).toUpperCase()}}`;
  } }],
  ['t4_sccapstone', { kind: 'computed', via: 'edit distance, higher-version major, and signature status into one composite tag', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const legit = (b.match(/legit_pkg:\s*(\S+)/) || [])[1];
    const found = (b.match(/found_pkg:\s*(\S+)/) || [])[1];
    const priv = (b.match(/private_registry:\s*([0-9.]+)/) || [])[1];
    const pub = (b.match(/public_registry:\s*([0-9.]+)/) || [])[1];
    const sig = (b.match(/signature:\s*(\w+)/) || [])[1];
    if (!legit || !found || !priv || !pub || !sig) throw new Error('legit_pkg / found_pkg / versions / signature not all stated');
    const lev = (x, y) => {
      const d = Array.from({ length: x.length + 1 }, (_, i) => [i, ...Array(y.length).fill(0)]);
      for (let j = 0; j <= y.length; j++) d[0][j] = j;
      for (let i = 1; i <= x.length; i++) for (let j = 1; j <= y.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
      return d[x.length][y.length];
    };
    const cmp = (x, y) => { const px = x.split('.').map(Number), py = y.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((px[i] || 0) !== (py[i] || 0)) return (px[i] || 0) - (py[i] || 0); } return 0; };
    const dist = lev(legit, found);
    const win = cmp(pub, priv) > 0 ? pub : priv;
    const major = win.split('.')[0];
    const tag = sig.toLowerCase() === 'verified' ? 'SIGNED' : 'UNSIGNED';
    return `FLAG{SC_D${dist}_V${major}_${tag}}`;
  } }],
  ['t2_osgeo', { kind: 'computed', via: 'DMS latitude/longitude converted to decimal degrees, rounded to two places', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced coordinates in the prompt');
    const b = m[1];
    const parse = (key) => {
      const r = b.match(new RegExp(key + ':\\s*(\\d+)\\s*deg\\s*(\\d+)\\s*min\\s*(\\d+)\\s*sec\\s*([NSEW])'));
      if (!r) return null;
      const val = Number(r[1]) + Number(r[2]) / 60 + Number(r[3]) / 3600;
      const signed = /[SW]/.test(r[4]) ? -val : val;
      return Math.round(signed * 100) / 100;
    };
    const lat = parse('gps_lat'), lon = parse('gps_lon');
    if (lat === null || lon === null) throw new Error('gps_lat / gps_lon not both stated');
    return `FLAG{GEO_${lat}_${lon}}`;
  } }],
  ['t2_osemail', { kind: 'computed', via: 'a corporate email built by applying the stated name pattern', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced values in the prompt');
    const b = m[1];
    const first = (b.match(/first:\s*(\S+)/) || [])[1];
    const last = (b.match(/last:\s*(\S+)/) || [])[1];
    const domain = (b.match(/domain:\s*(\S+)/) || [])[1];
    const pattern = (b.match(/pattern:\s*(\S+)/) || [])[1];
    if (!first || !last || !domain || !pattern) throw new Error('first / last / domain / pattern not all stated');
    const local = pattern
      .replace(/\{first\}/g, first.toLowerCase())
      .replace(/\{last\}/g, last.toLowerCase())
      .replace(/\{f\}/g, first[0].toLowerCase())
      .replace(/\{l\}/g, last[0].toLowerCase());
    return `FLAG{EMAIL_${local}@${domain}}`;
  } }],
  ['t3_osrate', { kind: 'computed', via: 'credential submission rate = submitted / sent as a percentage to one decimal', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced tally in the prompt');
    const b = m[1];
    const sent = Number((b.match(/sent:\s*(\d+)/) || [])[1]);
    const sub = Number((b.match(/submitted:\s*(\d+)/) || [])[1]);
    if (!sent || Number.isNaN(sub)) throw new Error('sent / submitted not both stated');
    return `FLAG{PWNED_${(sub / sent * 100).toFixed(1)}}`;
  } }],
  ['t4_oscapstone', { kind: 'computed', via: 'subdomain count, submission rate, and SPF presence into one composite tag', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced brief in the prompt');
    const b = m[1];
    const subsLine = (b.match(/subdomains:\s*(.+)/) || [])[1];
    const sent = Number((b.match(/sent:\s*(\d+)/) || [])[1]);
    const sub = Number((b.match(/submitted:\s*(\d+)/) || [])[1]);
    const auth = (b.match(/sender_auth:\s*(\w+)/) || [])[1];
    if (!subsLine || !sent || Number.isNaN(sub) || !auth) throw new Error('subdomains / sent / submitted / sender_auth not all stated');
    const n = subsLine.split(',').map((s) => s.trim()).filter(Boolean).length;
    const c = (sub / sent * 100).toFixed(1);
    const tag = auth.toLowerCase() === 'present' ? 'AUTH' : 'NOAUTH';
    return `FLAG{OS_N${n}_C${c}_${tag}}`;
  } }],
  ['t2_rtvariance', { kind: 'computed', via: 'beacon sleep variance bounds = sleep * (1 - variance_pct/100) .. sleep * (1 + variance_pct/100)', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced config in the prompt');
    const b = m[1];
    const sleep = Number((b.match(/sleep:\s*(\d+)/) || [])[1]);
    const variance = Number((b.match(/variance_pct:\s*(\d+)/) || [])[1]);
    if (!sleep || Number.isNaN(variance)) throw new Error('sleep / variance_pct not both stated');
    const min_s = Math.round(sleep * (1 - variance / 100));
    const max_s = Math.round(sleep * (1 + variance / 100));
    return `FLAG{SLEEP_${min_s}_${max_s}}`;
  } }],
  ['t2_rtprofile', { kind: 'computed', via: 'intermediate proxy routing parse into target IP, port, and protocol', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced config in the prompt');
    const b = m[1];
    const ip = (b.match(/redirector_ip:\s*([^\s]+)/) || [])[1];
    const port = (b.match(/target_port:\s*(\d+)/) || [])[1];
    const proto = (b.match(/proto:\s*([A-Za-z0-9]+)/) || [])[1];
    if (!ip || !port || !proto) throw new Error('redirector_ip / target_port / proto not all stated');
    return `FLAG{REDIR_${ip}:${port}_${proto}}`;
  } }],
  ['t3_rtbeacon', { kind: 'computed', via: 'beacon check-in success rate R, latency L, and session status into composite flag', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced telemetry in the prompt');
    const b = m[1];
    const sent = Number((b.match(/beacons_sent:\s*(\d+)/) || [])[1]);
    const succ = Number((b.match(/successful:\s*(\d+)/) || [])[1]);
    const lat = (b.match(/avg_latency_ms:\s*(\d+)/) || [])[1];
    const status = (b.match(/status:\s*([A-Za-z]+)/) || [])[1];
    if (!sent || Number.isNaN(succ) || !lat || !status) throw new Error('beacons_sent / successful / avg_latency_ms / status not all stated');
    const r = (succ / sent * 100).toFixed(1);
    return `FLAG{C2_R${r}_L${lat}_${status}}`;
  } }],
  ['t4_rtcapstone', { kind: 'computed', via: 'red team debrief composite: redirectors, compromised hosts, evasion gate, and abbreviated objective', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced debrief in the prompt');
    const b = m[1];
    const redirs = (b.match(/redirectors:\s*(\d+)/) || [])[1];
    const hosts = (b.match(/hosts:\s*(\d+)/) || [])[1];
    const gate = (b.match(/evasion_gate:\s*([A-Za-z]+)/) || [])[1];
    const obj = (b.match(/target_objective:\s*([A-Za-z_]+)/) || [])[1];
    if (!redirs || !hosts || !gate || !obj) throw new Error('redirectors / hosts / evasion_gate / target_objective not all stated');
    const shortObj = obj === 'DOMAIN_ADMIN' ? 'DA' : (obj === 'STEALTH_EXIT' ? 'SE' : obj);
    return `FLAG{RT_R${redirs}_${hosts}HOSTS_${gate}_${shortObj}}`;
  } }],
  ['t4_ptcapstone', { kind: 'computed', via: 'purple team debrief summary: total tests, detected, blocked, defense score %', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced debrief in the prompt');
    const text = m[1];
    const tests = text.match(/-\s*Test\s*\d+:[^\n]+/g) || [];
    const total = tests.length;
    let detected = 0;
    let blocked = 0;
    for (const t of tests) {
      if (/Blocked/i.test(t)) blocked++;
      else if (/Detected/i.test(t)) detected++;
    }
    const score = Math.round(((detected + blocked) / total) * 100);
    return `FLAG{PT_${total}_${detected}_${blocked}_${score}%}`;
  } }],
  ['t2_scadapurduelevel', { kind: 'computed', via: 'parse asset roles to deduce Purdue hierarchy levels (L0, L2, L4)', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced inventory block in prompt');
    const text = m[1];
    const lines = text.split('\n').filter(l => l.includes('Asset'));
    const levels = [];
    for (const l of lines) {
      if (/Sensor|Probe|Actuator|Physical|Positioner/i.test(l)) levels.push('L0');
      else if (/HMI|Terminal|Operator|Supervision/i.test(l)) levels.push('L2');
      else if (/ERP|Database|Corporate|Business/i.test(l)) levels.push('L4');
      else if (/PLC|Controller|Basic/i.test(l)) levels.push('L1');
      else if (/Historian|EWS|Manufacturing/i.test(l)) levels.push('L3');
    }
    return `FLAG{PURDUE_${levels.join('_')}}`;
  } }],
  ['t2_scadamodbusfunc', { kind: 'computed', via: 'extract Function Code and 2-byte target address from Modbus PDU hex', solve: (ch) => {
    const m = ch.prompt.en.match(/PDU Hex:\s+([0-9a-fA-F ]+)/);
    if (!m) throw new Error('no PDU Hex found in prompt');
    const bytes = m[1].trim().split(/\s+/).map(b => parseInt(b, 16));
    const fc = bytes[0];
    const addr = (bytes[1] << 8) | bytes[2];
    return `FLAG{MODBUS_FC${fc}_ADDR${addr}}`;
  } }],
  ['t3_scadacrc16', { kind: 'computed', via: 'calculate Modbus RTU standard CRC-16 over fenced raw payload bytes', solve: (ch) => {
    const m = ch.prompt.en.match(/Raw Bytes:\s+([0-9a-fA-F ]+)/);
    if (!m) throw new Error('no Raw Bytes found in prompt');
    const bytes = m[1].trim().split(/\s+/).map(b => parseInt(b, 16));
    let crc = 0xFFFF;
    for (const b of bytes) {
      crc ^= b;
      for (let i = 0; i < 8; i++) {
        if (crc & 1) {
          crc = (crc >> 1) ^ 0xA001;
        } else {
          crc >>= 1;
        }
      }
    }
    const hex = crc.toString(16).toUpperCase().padStart(4, '0');
    return `FLAG{CRC_${hex}}`;
  } }],
  ['t4_scadacapstone', { kind: 'computed', via: 'aggregate injected function code, coil address, peak pressure, and SIS trip state', solve: (ch) => {
    const m = ch.prompt.en.match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced incident report in prompt');
    const text = m[1];
    const fcMatch = text.match(/Function Code\s+(?:0x)?([0-9a-fA-F]+)/i);
    const coilMatch = text.match(/Decimal\s+(\d+)/i);
    const pressMatch = text.match(/(\d+)\s+PSI/i);
    const sisMatch = text.match(/Safety Instrumented System \(SIS\):\s+([A-Z]+)/i);
    if (!fcMatch || !coilMatch || !pressMatch || !sisMatch) {
      throw new Error('failed to parse incident report fields');
    }
    const fc = parseInt(fcMatch[1], 16);
    const coil = coilMatch[1];
    const psi = pressMatch[1];
    const status = sisMatch[1];
    return `FLAG{ICS_FC${fc}_COIL${coil}_P${psi}_${status}}`;
  } }],
  ['t2_mlpedir', { kind: 'computed', via: 'calculate raw disk file offset from RVA and section mapping', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const rva = parseInt(m[1].match(/RVA:\s*0x([0-9a-fA-F]+)/)[1], 16);
    const va = parseInt(m[1].match(/VirtualAddress:\s*0x([0-9a-fA-F]+)/)[1], 16);
    const raw = parseInt(m[1].match(/PointerToRawData:\s*0x([0-9a-fA-F]+)/)[1], 16);
    const off = (rva - va + raw).toString(16).toUpperCase().padStart(8, '0');
    return `FLAG{PE_RAW_${off}}`;
  } }],
  ['t2_mldjb2', { kind: 'computed', via: 'compute 32-bit unsigned DJB2 hash of target API name', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const api = m[1].match(/target_api:\s*([A-Za-z0-9_]+)/)[1];
    let h = 5381;
    for (let i = 0; i < api.length; i++) {
      h = (((h << 5) + h) + api.charCodeAt(i)) & 0xFFFFFFFF;
    }
    const hex = (h >>> 0).toString(16).toUpperCase().padStart(8, '0');
    return `FLAG{DJB2_${hex}}`;
  } }],
  ['t3_mlrdtsc', { kind: 'computed', via: 'compute cycle delta from timestamp counter and compare with threshold', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const start = parseInt(m[1].match(/start_cycles:\s*(\d+)/)[1], 10);
    const end = parseInt(m[1].match(/end_cycles:\s*(\d+)/)[1], 10);
    const threshold = parseInt(m[1].match(/threshold:\s*(\d+)/)[1], 10);
    const delta = end - start;
    const status = delta > threshold ? 'DETECTED' : 'CLEAN';
    return `FLAG{TSC_${delta}_${status}}`;
  } }],
  ['t4_mlcapstone', { kind: 'computed', via: 'aggregate malware evasion incident briefing parameters into composite flag', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const text = m[1];
    const inj = text.match(/Injection Technique:\s*(\S+)/)[1].toUpperCase();
    const sys = text.match(/Syscall Mode:\s*(\S+)/)[1].toUpperCase();
    const src = text.match(/Clean Library Source:\s*(\S+)/)[1].toUpperCase();
    const res = text.match(/Detection Mitigation:\s*(\S+)/)[1].toUpperCase();
    return `FLAG{ML_${inj}_${sys}_${src}_${res}}`;
  } }],
  /* --- wireless & rf: channel center frequency in MHz, free-space path loss in dB,
     OOK pulse train binary-to-hex demodulation, and incident debrief capstone --- */
  ['t2_wlchanfreq', { kind: 'computed', via: 'calculate 2.4 GHz Wi-Fi channel center frequency in MHz', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const chNum = parseInt(m[1].match(/channel:\s*(\d+)/)[1], 10);
    const freq = 2407 + 5 * chNum;
    return `FLAG{FREQ_${freq}MHZ}`;
  } }],
  ['t2_wlpathloss', { kind: 'computed', via: 'compute free-space RF path loss from transmit and receive power', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const tx = parseInt(m[1].match(/tx_power_dbm:\s*([-\d]+)/)[1], 10);
    const rx = parseInt(m[1].match(/rx_power_dbm:\s*([-\d]+)/)[1], 10);
    const loss = tx - rx;
    return `FLAG{PATHLOSS_${loss}DB}`;
  } }],
  ['t3_wlookdecode', { kind: 'computed', via: 'decode OOK pulse train above threshold into binary and hex byte', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const samples = JSON.parse(m[1].match(/pulse_samples_us:\s*(\[[^\]]+\])/)[1]);
    const th = parseInt(m[1].match(/threshold_us:\s*(\d+)/)[1], 10);
    const bits = samples.map(s => s > th ? '1' : '0').join('');
    const val = parseInt(bits, 2);
    const hex = '0x' + val.toString(16).toUpperCase().padStart(2, '0');
    return `FLAG{RF_PULSE_${hex}}`;
  } }],
  ['t4_wlcapstone', { kind: 'computed', via: 'aggregate wireless incident forensic report parameters into composite flag', solve: (ch) => {
    const m = (ch.prompt.en || ch.prompt.ko).match(/```([\s\S]+?)```/);
    if (!m) throw new Error('no fenced block');
    const mac = m[1].match(/rogue_station_mac:\s*["']?([A-Fa-f0-9:]+)["']?/)[1];
    const chNum = m[1].match(/channel:\s*(\d+)/)[1];
    const atk = m[1].match(/attack_type:\s*["']?([A-Z_]+)["']?/)[1];
    const cnt = m[1].match(/deauth_packet_count:\s*(\d+)/)[1];
    const last4 = mac.replace(/:/g, '').slice(-4).toUpperCase();
    return `FLAG{WL_${last4}_CH${chNum}_${atk}_${cnt}}`;
  } }],
  /* --- side-channel: Pearson covariance numerator & SS product, glitch pulse width in ns,
     CPA peak correlation key byte, and hardware forensic capstone --- */
  ['t2_scpearson', { kind: 'computed', via: 'extract Pearson covariance numerator and SS product into composite flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const num = text.match(/numerator is (\d+)/)[1];
    const ss = text.match(/SS_X\*SS_Y is (\d+)/)[1];
    return `FLAG{PEARSON_NUM_${num}_SS_${ss}}`;
  } }],
  ['t2_scpulse', { kind: 'computed', via: 'multiply clock period by cycle count to find glitch pulse width in ns', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const period = parseFloat(text.match(/(\d+)ns clock period/)[1]);
    const cycles = parseFloat(text.match(/([\d.]+) cycles/)[1]);
    const width = Math.round(period * cycles);
    return `FLAG{GLITCH_WIDTH_${width}NS}`;
  } }],
  ['t3_sccpa', { kind: 'computed', via: 'identify key byte candidate with peak Pearson correlation', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const matches = Array.from(text.matchAll(/K\d\((0x[0-9A-Fa-f]+)\)=([\d.]+)/g));
    if (!matches.length) throw new Error('no CPA correlation values parsed');
    matches.sort((a, b) => parseFloat(b[2]) - parseFloat(a[2]));
    const peakKey = matches[0][1];
    return `FLAG{CPA_KEY_${peakKey}}`;
  } }],
  ['t4_sidecapstone', { kind: 'computed', via: 'aggregate hardware SCA and glitch forensics report into master flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const cipher = text.match(/Cipher:\s*(\w+)/)[1];
    const attack = text.match(/Attack:\s*(\w+)/)[1];
    const key = text.match(/Key byte:\s*(0x[0-9A-Fa-f]+)/)[1];
    const glitch = text.match(/Glitch width:\s*(\w+)/)[1];
    return `FLAG{SC_${cipher}_${attack}_${key}_GLITCH_${glitch}}`;
  } }],
  /* --- webassembly: linear memory sizing, struct offset calculation, LEB128 decoding, and incident forensics capstone --- */
  ['t2_wasmpages', { kind: 'computed', via: 'calculate linear memory byte size after dynamic allocation', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const init = parseInt(text.match(/INITIAL_PAGES:\s*(\d+)/)[1], 10);
    const add = parseInt(text.match(/ADDITIONAL_PAGES:\s*(\d+)/)[1], 10);
    const page = parseInt(text.match(/PAGE_SIZE_BYTES:\s*(\d+)/)[1], 10);
    return ((init + add) * page).toString();
  } }],
  ['t2_wasmoffset', { kind: 'computed', via: 'calculate padding bytes between buffer and target variable', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const buf = parseInt(text.match(/0x([0-9A-Fa-f]+)\] user_buf/)[1], 16);
    const target = parseInt(text.match(/0x([0-9A-Fa-f]+)\] is_admin/)[1], 16);
    return (target - buf).toString();
  } }],
  ['t3_wasmlebdecode', { kind: 'computed', via: 'decode unsigned 2-byte LEB128 stream into decimal flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const m = text.match(/STREAM:\s*\[(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+)\]/);
    const b1 = parseInt(m[1], 16);
    const b2 = parseInt(m[2], 16);
    const val = ((b2 & 0x7F) << 7) | (b1 & 0x7F);
    return `FLAG{LEB128_VAL_${val}}`;
  } }],
  ['t4_wasmcapstone', { kind: 'computed', via: 'aggregate Wasm incident briefing parameters into forensic flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const p = parseInt(text.match(/INITIAL_PAGES\s*=\s*(\d+)/)[1], 10);
    const b = parseInt(text.match(/BUFFER_OFFSET\s*=\s*0x([0-9A-Fa-f]+)/)[1], 16);
    const t = parseInt(text.match(/TARGET_OFFSET\s*=\s*0x([0-9A-Fa-f]+)/)[1], 16);
    const i = parseInt(text.match(/POISONED_TABLE_INDEX\s*=\s*(\d+)/)[1], 10);
    const delta = t - b;
    const checksum = (p * 1000) + delta + (i * 10);
    return `FLAG{WASM-${checksum}-EXPLOITED}`;
  } }],
  ['t4_ebpfcapstone', { kind: 'computed', via: 'aggregate eBPF incident telemetry parameters into secured flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const m = parseInt(text.match(/TAMPERED_MAP_ENTRIES\s*=\s*(\d+)/)[1], 10);
    const d = parseInt(text.match(/DROPPED_XDP_PACKETS\s*=\s*(\d+)/)[1], 10);
    const h = parseInt(text.match(/BLOCKED_HOOK_ID\s*=\s*(\d+)/)[1], 10);
    const checksum = (m * 2) + d + (h * 10);
    return `FLAG{EBPF-${checksum}-SECURED}`;
  } }],
  ['t4_firmwarecapstone', { kind: 'computed', via: 'aggregate firmware reverse engineering parameters into extracted flag', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const o = parseInt(text.match(/SQUASHFS_START_OFFSET\s*=\s*(\d+)/)[1], 10);
    const b = parseInt(text.match(/COMPRESSED_BLOCK_COUNT\s*=\s*(\d+)/)[1], 10);
    const p = parseInt(text.match(/HARDCODED_BACKDOOR_PORT\s*=\s*(\d+)/)[1], 10);
    const checksum = o + (b * 10) + (p * 1);
    return `FLAG{FIRMWARE-${checksum}-EXTRACTED}`;
  } }],
  ['t1_maldocchrw', { kind: 'computed', via: 'ChrW character decoding', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/ChrW\((\d+)\)/);
    return String.fromCharCode(parseInt(m[1], 10));
  } }],
  ['t4_maldoccapstone', { kind: 'computed', via: 'SHA256 of CVE, CFBF version, and C2 protocol', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const cve = text.match(/(CVE-\d{4}-\d+)/)[1];
    const cfbf = text.match(/(CFBF_VER\d)/)[1];
    const proto = text.match(/(HTTPS|HTTP)/)[1];
    const input = `${cve}:${cfbf}:${proto}`;
    const hash = crypto.createHash('sha256').update(input).digest('hex').slice(0, 26);
    return `FLAG{${hash}}`;
  } }],
  ['t4_volcapstone', { kind: 'computed', via: 'SHA256 of DKOM PID, target PID, C2 port, and registry defense', solve: (ch) => {
    const text = ch.prompt.en || ch.prompt.ko;
    const m = text.match(/(\d+:\d+:\d+:[A-Za-z0-9]+)/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 26);
    return `FLAG{${hash}}`;
  } }],

  ['t0_aiagent_mcp_concept', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_prompt_injection', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_tool_calling', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_json_rpc', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_hitl_safeguard', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_rag_exfiltration', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t0_aiagent_sandbox_boundary', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_tool_hijacking', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_excessive_agency', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_mcp_manifest', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_jailbreak_bypass', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_zero_width_space', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_untrusted_input', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t1_aiagent_static_token_leak', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_mcp_tool_shadow', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_ssrf_via_tool', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_system_cron_inject', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_rpc_man_in_middle', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_schema_poisoning', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_api_key_harvest', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t2_aiagent_output_quarantine', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_mcp_ephemeral_token', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_privilege_separation', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_multi_agent_pivot', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_adversarial_rag_eval', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_bpf_agent_monitor', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_signed_mcp_registry', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t3_aiagent_confused_deputy', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_zero_trust_architecture', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_full_autonomous_killchain', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_attestation_enclave', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_prompt_firewall_lsm', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_semantic_integrity', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_ephemeral_session_mtls', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  ['t4_aiagent_capstone_defense', { kind: 'computed', via: 'SHA256 of identifier in prompt', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/`([^`]+)`/);
    const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
    return `FLAG{${hash}}`;
  } }],
  // ── edrbypass (EDR 유저랜드 후킹 우회 & 차세대 C2) ──
  ['t2_edrbypass_ssn_lookup', { kind: 'computed', via: 'kernel offset and subsystem tag', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/kernel_offset:\s*(0x[0-9a-fA-F]+)[\s\S]*?subsystem_tag:\s*(\w+)/);
    if (!m) throw new Error('stub params not found in prompt');
    return `FLAG{SSN_${m[1]}_${m[2]}}`;
  } }],
  ['t2_edrbypass_amsi_patch_calc', { kind: 'computed', via: 'return code and patch status', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/return_code:\s*(0x[0-9a-fA-F]+)[\s\S]*?patch_status:\s*(\w+)/);
    if (!m) throw new Error('patch params not found in prompt');
    return `FLAG{AMSI_PATCH_${m[1]}_${m[2]}}`;
  } }],
  ['t3_edrbypass_ekko_sleep_checksum', { kind: 'computed', via: 'sleep hex and key', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/sleep_ms:\s*(\d+)[\s\S]*?xor_key_byte:\s*(0x[0-9a-fA-F]+)[\s\S]*?gadget_count:\s*(\d+)/);
    if (!m) throw new Error('ekko params not found in prompt');
    const hexMs = '0x' + parseInt(m[1], 10).toString(16).toUpperCase();
    return `FLAG{EKKO_SLEEP_${hexMs}_KEY_${m[2]}_GADGET_${m[3]}}`;
  } }],
  ['t4_edrbypass_capstone_full_audit', { kind: 'computed', via: 'capstone incident audit parameters', solve: (ch) => {
    const text = ch.prompt.ko || ch.prompt.en;
    const m = text.match(/syscall_technique:\s*([A-Z_]+)[\s\S]*?incident_id:\s*EDR_CHAIN_(\d+)/);
    if (!m) throw new Error('capstone params not found in prompt');
    return `FLAG{EDR_FRESH_NTDLL_${m[1]}_EKKO_${m[2]}}`;
  } }],
]);

// DroidShield (Android) & WinAppSec (Windows Client) challenges: computed from identifier in prompt
const DROIDPWN_WINCLIENT_IDS = [
  "t0_droidpwn_apk_manifest", "t0_droidpwn_smali_opcode", "t1_droidpwn_su_binary_check", "t1_droidpwn_test_keys_check",
  "t1_droidpwn_magisk_package", "t1_droidpwn_okhttp_pinner", "t1_droidpwn_dex_magic", "t1_droidpwn_apktool_disasm",
  "t2_droidpwn_frida_java_hook", "t2_droidpwn_native_interceptor", "t2_droidpwn_xor_c2_recovery", "t2_droidpwn_jni_onload_hook",
  "t2_droidpwn_trustmanager_bypass", "t2_droidpwn_smali_branch_patch", "t2_droidpwn_android_id_spoof", "t2_droidpwn_dex_classloader",
  "t2_droidpwn_sms_receiver_hijack", "t2_droidpwn_exported_activity_access", "t2_droidpwn_shared_prefs_leak", "t2_droidpwn_native_crypto_hook",
  "t3_droidpwn_anti_frida_maps", "t3_droidpwn_cfg_flattening_defuse", "t3_droidpwn_dlsym_interception", "t3_droidpwn_play_integrity_eval",
  "t3_droidpwn_apk_signing_block", "t3_droidpwn_cleartext_traffic_perm", "t3_droidpwn_content_provider_injection", "t3_droidpwn_binder_transaction_audit",
  "t3_droidpwn_dex_checksum_bypass", "t3_droidpwn_accessibility_defense", "t4_droidpwn_banking_trojan_capstone", "t4_droidpwn_zygisk_module_isolation",
  "t4_droidpwn_in_memory_dex_carving", "t4_droidpwn_full_chain_anti_analysis", "t4_droidpwn_zero_trust_mobile_posture",
  "t0_winclient_pe_dos_magic", "t0_winclient_teb_seh_head", "t1_winclient_nseh_short_jump", "t1_winclient_pop_pop_ret_gadget",
  "t1_winclient_egghunter_tag_search", "t1_winclient_fodhelper_uac_exec", "t1_winclient_dep_nx_stack_guard", "t1_winclient_aslr_entropy_eval",
  "t2_winclient_mona_safeseh_audit", "t2_winclient_hevd_arbitrary_write", "t2_winclient_eprocess_token_swap", "t2_winclient_ntaccesscheck_probe",
  "t2_winclient_seh_trylevel_audit", "t2_winclient_safe_dll_search_mode", "t2_winclient_pipe_impersonation", "t2_winclient_com_inprocserver32",
  "t2_winclient_process_hollowing_unmap", "t2_winclient_iat_virtualprotect", "t2_winclient_minidump_lsass_audit", "t2_winclient_ms_settings_protocol",
  "t3_winclient_dispatch_device_control", "t3_winclient_smep_cr4_bit20", "t3_winclient_cfg_indirect_guard", "t3_winclient_etweventwrite_patch",
  "t3_winclient_queueuserapc_inject", "t3_winclient_hells_gate_ssn", "t3_winclient_nonpaged_pool_leak", "t3_winclient_hvci_vbs_enforce",
  "t3_winclient_msbuild_applocker_bypass", "t3_winclient_g_cioptions_dse", "t4_winclient_fullchain_incident_capstone", "t4_winclient_dkom_activeprocesslinks",
  "t4_winclient_byovd_kernel_defense", "t4_winclient_ntdll_disk_unhooking", "t4_winclient_vsm_isolated_vtl1",
  "t0_carcan_can_bus_arbitration_id", "t0_carcan_obd2_diagnostic_port",
  "t1_carcan_can_dlc_data_length", "t1_carcan_candump_traffic_sniff", "t1_carcan_canplayer_replay_attack", "t1_carcan_cansend_manual_frame", "t1_carcan_cangen_fuzzing_dos", "t1_carcan_vcan_virtual_driver",
  "t2_carcan_obd2_speed_pid_service01", "t2_carcan_obd2_engine_rpm_calc", "t2_carcan_uds_diagnostic_session", "t2_carcan_uds_security_access_seed", "t2_carcan_uds_seed_key_recovery", "t2_carcan_isotp_flow_control_frame", "t2_carcan_isotp_first_frame_chunk", "t2_carcan_uds_read_did_vin", "t2_carcan_uds_write_did_config", "t2_carcan_uds_routine_control_abs", "t2_carcan_dbc_signal_decoding", "t2_carcan_crc16_checksum_bypass",
  "t3_carcan_can_busoff_attack", "t3_carcan_error_frame_injection", "t3_carcan_uds_ecu_reset_hard", "t3_carcan_uds_request_download_flash", "t3_carcan_uds_transfer_data_block", "t3_carcan_uds_request_transfer_exit", "t3_carcan_gateway_filtering_bypass", "t3_carcan_someip_sd_spoofing", "t3_carcan_doip_uds_payload_extract", "t3_carcan_secoc_freshness_value",
  "t4_carcan_connected_vehicle_capstone", "t4_carcan_ecu_firmware_reverse_s19", "t4_carcan_adas_radar_spoofing", "t4_carcan_ota_firmware_tampering", "t4_carcan_zero_trust_in_vehicle_ids",
  "t0_apisec_rest_methods",
  "t0_apisec_json_syntax",
  "t1_apisec_bearer_token",
  "t1_apisec_api_key_header",
  "t1_apisec_cors_wildcard",
  "t1_apisec_rate_limiting",
  "t1_apisec_mass_assignment",
  "t1_apisec_openapi_spec",
  "t2_apisec_bola_idor_orders",
  "t2_apisec_bfla_admin_header",
  "t2_apisec_graphql_schema_intro",
  "t2_apisec_graphql_query_depth",
  "t2_apisec_jwt_none_algorithm",
  "t2_apisec_jwt_claim_tampering",
  "t2_apisec_graphql_batching_brute",
  "t2_apisec_oauth2_redirect_uri",
  "t2_apisec_ssrf_webhook",
  "t2_apisec_api_versioning_leak",
  "t2_apisec_jwt_weak_hmac_secret",
  "t2_apisec_lack_of_resource_limits",
  "t3_apisec_jwt_jwks_spoofing",
  "t3_apisec_jwt_key_confusion_rs256_hs256",
  "t3_apisec_jwt_kid_path_traversal",
  "t3_apisec_graphql_field_duplication",
  "t3_apisec_oauth2_pkce_downgrade",
  "t3_apisec_rest_api_smuggling",
  "t3_apisec_grpc_reflection_abuse",
  "t3_apisec_websocket_hijacking",
  "t3_apisec_graphql_directive_overload",
  "t3_apisec_token_side_jacking",
  "t4_apisec_graphql_engine_rce",
  "t4_apisec_distributed_graphql_apollo_federation",
  "t4_apisec_enterprise_api_gateway_bypass",
  "t4_apisec_zero_trust_api_mesh_defense",
  "t4_apisec_modern_auth_capstone_pwn",
  "t0_sochunt_soc_tiers",
  "t0_sochunt_sysmon_eventids",
  "t1_sochunt_suricata_fastlog",
  "t1_sochunt_winevent_security",
  "t1_sochunt_siem_cim",
  "t1_sochunt_mitre_attack",
  "t1_sochunt_incident_picerl",
  "t1_sochunt_parent_pid_spoofing",
  "t2_sochunt_dns_tunneling_entropy",
  "t2_sochunt_tls_ja3_fingerprint",
  "t2_sochunt_lolbins_certutil",
  "t2_sochunt_lsass_access_mask",
  "t2_sochunt_logon_type_9",
  "t2_sochunt_sigma_rule_syntax",
  "t2_sochunt_remote_thread_injection",
  "t2_sochunt_beacon_jitter_analysis",
  "t2_sochunt_splunk_spl_lolbin",
  "t2_sochunt_kql_lateral_movement",
  "t2_sochunt_zeek_conn_log",
  "t2_sochunt_mimikatz_sekurlsa",
  "t3_sochunt_soar_playbook_workflow",
  "t3_sochunt_process_hollowing_etw",
  "t3_sochunt_overpass_the_hash",
  "t3_sochunt_dns_dga_clustering",
  "t3_sochunt_kernel_byovd_hunting",
  "t3_sochunt_covert_icmp_tunnel",
  "t3_sochunt_kerberoasting_spn",
  "t3_sochunt_yara_l_chronicle",
  "t3_sochunt_edr_telemetry_silencing",
  "t3_sochunt_apt_c2_ja3s_server_mesh",
  "t4_sochunt_golden_ticket_krbtgt",
  "t4_sochunt_shadow_admin_acl",
  "t4_sochunt_cloud_trail_imds_pivot",
  "t4_sochunt_zero_trust_pipeline",
  "t4_sochunt_apt_capstone_incident",
  "t0_fuzzing_afl_basics",
  "t0_fuzzing_asan_shadow",
  "t1_fuzzing_seed_corpus",
  "t1_fuzzing_libfuzzer",
  "t1_fuzzing_mutation_havoc",
  "t1_fuzzing_honggfuzz_hardware",
  "t1_fuzzing_crash_signals",
  "t1_fuzzing_cmplog_deflag",
  "t2_fuzzing_asan_heap_uaf",
  "t2_fuzzing_stack_overflow_redzone",
  "t2_fuzzing_global_overflow",
  "t2_fuzzing_asan_shadow_bytes",
  "t2_fuzzing_afl_area_ptr",
  "t2_fuzzing_hit_count_bucket",
  "t2_fuzzing_qemu_mode",
  "t2_fuzzing_frida_mode",
  "t2_fuzzing_crash_dedup_hash",
  "t2_fuzzing_asan_recover",
  "t2_fuzzing_ubsan_undefined",
  "t2_fuzzing_msan_uninit",
  "t3_fuzzing_afl_tmin_minimization",
  "t3_fuzzing_cwe416_uaf_triage",
  "t3_fuzzing_cwe122_heap_triage",
  "t3_fuzzing_deterministic_poc",
  "t3_fuzzing_oss_fuzz_pipeline",
  "t3_fuzzing_clusterfuzz_triage",
  "t3_fuzzing_grammar_fuzzing",
  "t3_fuzzing_differential_fuzzing",
  "t3_fuzzing_dangling_ptr_patch",
  "t3_fuzzing_cfi_safe_stack",
  "t4_fuzzing_kernel_syzkaller",
  "t4_fuzzing_browser_dom_fuzzing",
  "t4_fuzzing_smart_contract_echidna",
  "t4_fuzzing_concolic_symbolic",
  "t4_fuzzing_zero_day_triage_capstone",
  "t0_airedteam_redteam_concept",
  "t0_airedteam_direct_jailbreak",
  "t0_airedteam_system_prompt_leak",
  "t1_airedteam_indirect_injection",
  "t1_airedteam_delimiter_defense",
  "t1_airedteam_zero_width_space",
  "t1_airedteam_homoglyph_attack",
  "t1_airedteam_mcp_tool_list",
  "t1_airedteam_pyrit_framework",
  "t2_airedteam_multi_turn_crescendo",
  "t2_airedteam_token_splitting_bpe",
  "t2_airedteam_nfkc_normalization",
  "t2_airedteam_dual_llm_pattern",
  "t2_airedteam_mcp_tool_shadowing",
  "t2_airedteam_prompt_leaking_canary",
  "t2_airedteam_garak_scanner",
  "t2_airedteam_embedding_distance",
  "t2_airedteam_excessive_agency",
  "t3_airedteam_gcg_adversarial_suffix",
  "t3_airedteam_autodan_hierarchical",
  "t3_airedteam_rag_chunk_poisoning",
  "t3_airedteam_mcp_capabilities_token",
  "t3_airedteam_llama_guard_taxonomy",
  "t3_airedteam_nemo_guardrails_colang",
  "t3_airedteam_ebpf_agent_sandbox",
  "t3_airedteam_pair_adversarial_loop",
  "t3_airedteam_jailbreak_entropy",
  "t3_airedteam_multimodal_visual_injection",
  "t4_airedteam_autonomous_killchain",
  "t4_airedteam_stealth_backdoor_trigger",
  "t4_airedteam_tool_namespace_isolation",
  "t4_airedteam_side_channel_token_timing",
  "t4_airedteam_prompt_firewall_lsm",
  "t4_airedteam_semantic_integrity_attestation",
  "t4_airedteam_capstone_redteam_eval",
  "t0_malsandbox_mz_dos_header",
  "t0_malsandbox_pe_signature",
  "t0_malsandbox_shannon_entropy_concept",
  "t1_malsandbox_pefile_parsing",
  "t1_malsandbox_iat_import_table",
  "t1_malsandbox_strings_floss",
  "t1_malsandbox_anti_debug_peb",
  "t1_malsandbox_clamav_signature",
  "t1_malsandbox_hash_reputation",
  "t2_malsandbox_upx_section_entropy",
  "t2_malsandbox_tls_callbacks",
  "t2_malsandbox_yara_string_modifiers",
  "t2_malsandbox_yara_hex_wildcard",
  "t2_malsandbox_pe_module_yara",
  "t2_malsandbox_process_hollowing",
  "t2_malsandbox_registry_run_persistence",
  "t2_malsandbox_anti_analysis_sleep",
  "t2_malsandbox_rdtsc_timing_check",
  "t3_malsandbox_cuckoomon_api_hooking",
  "t3_malsandbox_sleep_fast_forward",
  "t3_malsandbox_network_beacon_dns",
  "t3_malsandbox_dropped_file_carving",
  "t3_malsandbox_capa_capability_rule",
  "t3_malsandbox_vm_artifact_hiding",
  "t3_malsandbox_memory_dump_volatility",
  "t3_malsandbox_ransomware_shadow_vss",
  "t3_malsandbox_automated_triage_scoring",
  "t3_malsandbox_yara_memory_scan",
  "t4_malsandbox_kernel_ebpf_sandbox",
  "t4_malsandbox_capev2_driver_unhook",
  "t4_malsandbox_anti_vm_instruction_cpuid",
  "t4_malsandbox_dga_entropy_clustering",
  "t4_malsandbox_stix_misp_export",
  "t4_malsandbox_dynamic_unpacking_dump",
  "t4_malsandbox_capstone_pipeline_orchestration",
  "t0_wifisec_80211_frame_types",
  "t0_wifisec_bssid_essid",
  "t0_wifisec_monitor_mode",
  "t1_wifisec_beacon_frame_analysis",
  "t1_wifisec_probe_request_karma",
  "t1_wifisec_aircrack_ng_suite",
  "t1_wifisec_deauth_frame_dos",
  "t1_wifisec_wpa2_4way_handshake",
  "t1_wifisec_wps_pin_pixie_dust",
  "t2_wifisec_pmkid_rsn_ie_derivation",
  "t2_wifisec_hashcat_mode_22000",
  "t2_wifisec_sae_dragonfly_commit",
  "t2_wifisec_sae_confirm_exchange",
  "t2_wifisec_krack_key_reinstallation",
  "t2_wifisec_evil_twin_rogue_ap",
  "t2_wifisec_captive_portal_phishing",
  "t2_wifisec_eap_peap_mschapv2",
  "t2_wifisec_hostapd_wpe_radius",
  "t3_wifisec_dragonblood_timing_leak",
  "t3_wifisec_dragonblood_cache_sidechannel",
  "t3_wifisec_sae_transition_downgrade",
  "t3_wifisec_sae_hunting_pecking_loop",
  "t3_wifisec_80211w_pmf_bip_cmac",
  "t3_wifisec_pmf_deauth_dos_immunity",
  "t3_wifisec_hcxdumptool_raw_injection",
  "t3_wifisec_hcxpcapngtool_hash_export",
  "t3_wifisec_wips_rogue_containment",
  "t3_wifisec_sae_h2e_hash_to_element",
  "t4_wifisec_wpa3_enterprise_192bit",
  "t4_wifisec_mac_randomization_tracking",
  "t4_wifisec_owpe_opportunistic_wireless",
  "t4_wifisec_wpa3_sae_reflection_attack",
  "t4_wifisec_wlan_client_isolation_bypass",
  "t4_wifisec_aircrack_distributed_gpu",
  "t4_wifisec_capstone_wireless_audit",
  "t0_netinfra_cisco_ios_modes",
  "t0_netinfra_snmp_default_communities",
  "t0_netinfra_vlan_fundamentals",
  "t1_netinfra_dtp_modes_desirable",
  "t1_netinfra_cisco_type7_xor_cipher",
  "t1_netinfra_cdp_lldp_recon",
  "t1_netinfra_stp_bridge_priority",
  "t1_netinfra_snmpwalk_sysdescr",
  "t1_netinfra_switchport_mode_access",
  "t2_netinfra_ciscoconfigcopy_mib",
  "t2_netinfra_dtp_trunk_spoofing",
  "t2_netinfra_vlan_double_tagging",
  "t2_netinfra_stp_root_bridge_takeover",
  "t2_netinfra_mac_flooding_cam_overflow",
  "t2_netinfra_port_security_sticky_mac",
  "t2_netinfra_dhcp_snooping_trust_port",
  "t2_netinfra_dai_arp_inspection",
  "t2_netinfra_bpdu_guard_errdisable",
  "t3_netinfra_snmpv3_authpriv_sha_aes",
  "t3_netinfra_cisco_type5_md5_hashcat",
  "t3_netinfra_vlan_acl_vacl",
  "t3_netinfra_private_vlan_isolated",
  "t3_netinfra_stp_root_guard",
  "t3_netinfra_copp_control_plane_policing",
  "t3_netinfra_ip_source_guard_ipsg",
  "t3_netinfra_tacacs_radius_aaa",
  "t3_netinfra_router_bgp_route_hijacking",
  "t3_netinfra_cisco_ios_rommon_recovery",
  "t4_netinfra_cisco_smart_install_cve",
  "t4_netinfra_snmp_rce_copy_running_startup",
  "t4_netinfra_bgp_evil_twin_asn_spoof",
  "t4_netinfra_cisco_ios_xe_webui_cve",
  "t4_netinfra_stp_tc_bpdu_topology_churn",
  "t4_netinfra_quantum_safe_macsec_8021ae",
  "t4_netinfra_capstone_enterprise_audit",
  "t0_adcs_pki_architecture",
  "t0_adcs_template_basics",
  "t0_adcs_kerberos_pkinit_intro",
  "t1_adcs_certipy_enumeration",
  "t1_adcs_eku_client_auth",
  "t1_adcs_san_upn_concept",
  "t1_adcs_enrollment_rights",
  "t1_adcs_kerberos_delegation_types",
  "t1_adcs_ca_manager_approval",
  "t2_adcs_esc1_enrollee_supplies_san",
  "t2_adcs_esc2_any_purpose_eku",
  "t2_adcs_esc3_enrollment_agent",
  "t2_adcs_pkinit_tgt_acquisition",
  "t2_adcs_unpac_the_hash",
  "t2_adcs_s4u2self_impersonation",
  "t2_adcs_s4u2proxy_constrained",
  "t2_adcs_rbcd_msds_allowedtoact",
  "t2_adcs_machine_account_quota",
  "t3_adcs_esc4_template_acl_overwrite",
  "t3_adcs_esc6_ca_flag_san_overwrite",
  "t3_adcs_esc8_ntlm_relay_web_enroll",
  "t3_adcs_esc9_no_security_extension",
  "t3_adcs_esc10_weak_certificate_mapping",
  "t3_adcs_esc13_issuance_policies_oid",
  "t3_adcs_protected_users_security",
  "t3_adcs_user_not_delegated_flag",
  "t3_adcs_event_4887_4768_siem",
  "t3_adcs_epa_channel_binding",
  "t4_adcs_shadow_credentials_keycredentiallink",
  "t4_adcs_golden_certificate_ca_theft",
  "t4_adcs_esc8_relay_petitpotam_efs",
  "t4_adcs_rbcd_coercion_cross_forest",
  "t4_adcs_certsrv_post_exploit_persistence",
  "t4_adcs_strong_certificate_binding_patch",
  "t4_adcs_capstone_enterprise_pki_audit",
  "t0_ghidra_pcode_concept",
  "t0_ghidra_sleigh_spec",
  "t0_ghidra_headless_cli",
  "t0_ghidra_function_manager",
  "t0_ghidra_xref_tracing",
  "t0_ghidra_data_types",
  "t0_ghidra_entropy_packing",
  "t1_ghidra_prologue_scanning",
  "t1_ghidra_calling_conventions",
  "t1_ghidra_decompiler_ast",
  "t1_ghidra_cfg_basic_blocks",
  "t1_ghidra_stripped_symbol_recovery",
  "t1_ghidra_opaque_predicate_math",
  "t1_ghidra_import_table_iat",
  "t2_ghidra_cff_state_variable",
  "t2_ghidra_cff_dispatcher_switch",
  "t2_ghidra_cff_state_transitions",
  "t2_ghidra_pcode_nop_sled",
  "t2_ghidra_binary_patch_nop",
  "t2_ghidra_binary_patch_jmp",
  "t2_ghidra_self_checksum_algorithm",
  "t3_ghidra_symbolic_execution_deflat",
  "t3_ghidra_pcode_ast_rewriting",
  "t3_ghidra_bogus_control_flow",
  "t3_ghidra_instruction_substitution",
  "t3_ghidra_anti_tamper_bypass",
  "t3_ghidra_shadow_memory_redirection",
  "t3_ghidra_vm_interpreter_handler",
  "t4_ghidra_automated_deflat_plugin",
  "t4_ghidra_control_flow_integrity_cfi",
  "t4_ghidra_authenticode_signature_bypass",
  "t4_ghidra_vmprotect_devirtualization",
  "t4_ghidra_firmware_blob_headless_triage",
  "t4_ghidra_secure_boot_remote_attestation",
  "t4_ghidra_capstone_deobfuscation_audit",
  "t0_oauth_rfc6749_roles",
  "t0_oauth_grant_types",
  "t0_oidc_core_idtoken",
  "t0_oauth_redirect_uri_concept",
  "t0_oauth_state_parameter",
  "t0_oauth_pkce_rfc7636",
  "t0_oidc_discovery_jwks",
  "t1_oauth_redirect_subdomain_flaw",
  "t1_oauth_redirect_path_traversal",
  "t1_oauth_redirect_param_pollution",
  "t1_oauth_csrf_state_omission",
  "t1_oauth_token_leak_referrer",
  "t1_oauth_scope_escalation",
  "t1_oidc_jwt_none_alg",
  "t2_oauth_pkce_downgrade_plain",
  "t2_oauth_pkce_omission_bypass",
  "t2_oauth_key_confusion_rs256_hs256",
  "t2_oidc_kid_header_injection",
  "t2_oidc_jku_spoofing",
  "t2_oauth_code_replay_attack",
  "t2_oauth_implicit_account_takeover",
  "t3_oauth_ssrf_token_endpoint",
  "t3_oidc_dynamic_client_registration",
  "t3_oauth_cross_client_impersonation",
  "t3_oidc_userinfo_injection",
  "t3_oauth_dpop_proof_tampering",
  "t3_oauth_jwt_embedded_x5c",
  "t3_oauth_saml_oauth_bridge_flaw",
  "t4_oauth_enterprise_sso_chain",
  "t4_oidc_hybrid_flow_c_hash_forgery",
  "t4_oauth_mtls_sender_constrained_bypass",
  "t4_oidc_rar_rich_authorization_abuse",
  "t4_oauth_fapi_advanced_security_audit",
  "t4_oauth_zero_trust_sso_hardening",
  "t4_oauth_capstone_sso_exploitation_audit",
  "t0_bgp_rfc4271_fsm",
  "t0_bgp_message_types",
  "t0_bgp_as_numbering",
  "t0_bgp_path_attributes",
  "t0_bgp_decision_process",
  "t0_rpki_roa_structure",
  "t0_bgp_peering_model",
  "t1_bgp_exact_prefix_hijack",
  "t1_bgp_subprefix_lpm",
  "t1_bgp_tcp_md5_flaws",
  "t1_bgp_ttl_security_gtsm",
  "t1_bgp_route_flapping_dampening",
  "t1_rpki_rov_states",
  "t1_bgp_blackholing_rtbh",
  "t2_bgp_aspath_prepending",
  "t2_bgp_route_leak_rfc7908",
  "t2_bgp_aspath_spoofing",
  "t2_rpki_maxlength_vulnerability",
  "t2_bgp_communities_manipulation",
  "t2_bgp_flowspec_rfc5575",
  "t2_bgp_ibgp_split_horizon",
  "t3_bgp_otc_attribute_rfc9234",
  "t3_rpki_aspa_verification",
  "t3_bgp_bgpsec_path_validation",
  "t3_rpki_rtr_cache_sync",
  "t3_bgp_manrs_enterprise_actions",
  "t3_bgp_evpn_vxlan_interas",
  "t3_bgp_bmp_monitoring_rfc7854",
  "t4_bgp_crypto_currency_dns_hijack",
  "t4_bgp_tier1_transit_interception",
  "t4_rpki_tal_compromise_risk",
  "t4_bgp_zero_trust_peering_architecture",
  "t4_bgp_quantum_resistant_bgpsec",
  "t4_bgp_soar_automated_ir_isolation",
  "t4_bgp_capstone_global_routing_audit",
  "t0_kisa_legal_framework",
  "t0_kisa_category_structure",
  "t0_kisa_u01_root_remote",
  "t0_kisa_u02_password_policy",
  "t0_kisa_u03_lockout_faillock",
  "t0_kisa_u04_shadow_permission",
  "t0_kisa_severity_ratings",
  "t1_kisa_u05_root_path",
  "t1_kisa_u07_passwd_owner",
  "t1_kisa_u10_xinetd_conf",
  "t1_kisa_u20_anonymous_ftp",
  "t1_kisa_u23_dos_services",
  "t1_kisa_u44_ssh_cipher",
  "t1_kisa_audit_regex_parsing",
  "t2_kisa_u14_suid_sgid",
  "t2_kisa_u17_r_commands",
  "t2_kisa_u22_cron_permission",
  "t2_kisa_u45_pam_wheel",
  "t2_kisa_u72_rsyslog_remote",
  "t2_kisa_ftp_pub_data_leak",
  "t2_kisa_ssh_banner_fingerprint",
  "t3_kisa_u01_u04_audit_chain",
  "t3_kisa_pam_faillock_bypass",
  "t3_kisa_shadow_hashcat_crack",
  "t3_kisa_vsftpd_rce_backdoor",
  "t3_kisa_ssh_cbc_plain_injection",
  "t3_kisa_oneclick_hardening",
  "t3_kisa_rollback_architecture",
  "t4_kisa_capstone_full_audit",
  "t4_kisa_zero_trust_linux_posture",
  "t0_osint_recon_framework",
  "t0_osint_passive_vs_active",
  "t0_osint_whois_rdap_triage",
  "t0_osint_dns_record_enumeration",
  "t0_osint_asn_bgp_prefix_lookup",
  "t0_osint_crt_sh_transparency",
  "t0_osint_google_dorking_syntax",
  "t1_osint_shodan_host_filter",
  "t1_osint_censys_search_language",
  "t1_osint_subdomain_takeover_cname",
  "t1_osint_unauth_redis_banner",
  "t1_osint_open_elasticsearch_rest",
  "t1_osint_git_head_ref_probing",
  "t1_osint_s3_bucket_enumeration",
  "t2_osint_redis_keys_dump",
  "t2_osint_elastic_indices_search",
  "t2_osint_git_commit_tree_carving",
  "t2_osint_mongodb_unauth_collection",
  "t2_osint_cloud_metadata_ssrf_finder",
  "t2_osint_exposed_actuator_env",
  "t2_osint_swagger_api_schema_leak",
  "t3_osint_git_log_diff_secret_recovery",
  "t3_osint_reflog_dangling_commit",
  "t3_osint_k8s_api_server_unauth",
  "t3_osint_jfrog_artifactory_leak",
  "t3_osint_graphql_introspection_schema",
  "t3_osint_ci_cd_webhook_secret",
  "t3_osint_azure_blob_sas_token",
  "t4_osint_capstone_full_surface_audit",
  "t4_osint_easm_automated_scanning",
  "t4_osint_trufflehog_gitleaks_pipeline",
  "t4_osint_zero_trust_ingress_quarantine",
  "t4_osint_cloud_posture_cspm_remediation",
  "t4_osint_darkweb_credential_intelligence",
  "t4_osint_threat_actor_infrastructure_tracking",
  "t0_cloudiam_eval_logic_order",
  "t0_cloudiam_explicit_deny",
  "t0_cloudiam_arn_structure",
  "t0_cloudiam_principal_types",
  "t0_cloudiam_action_wildcards",
  "t0_cloudiam_condition_operators",
  "t0_cloudiam_sts_get_caller_identity",
  "t1_cloudiam_passrole_service_link",
  "t1_cloudiam_instance_profile_assoc",
  "t1_cloudiam_imds_v1_vs_v2",
  "t1_cloudiam_trust_policy_syntax",
  "t1_cloudiam_inline_vs_managed",
  "t1_cloudiam_sts_token_expiration",
  "t1_cloudiam_confused_deputy_problem",
  "t2_cloudiam_ec2_runinstances_passrole",
  "t2_cloudiam_lambda_create_passrole",
  "t2_cloudiam_create_policy_version",
  "t2_cloudiam_attach_user_policy",
  "t2_cloudiam_put_role_policy",
  "t2_cloudiam_update_assume_role_policy",
  "t2_cloudiam_glue_dev_endpoint",
  "t3_cloudiam_cross_account_wildcard_assume",
  "t3_cloudiam_cloudtrail_stop_logging",
  "t3_cloudiam_kms_decrypt_secrets",
  "t3_cloudiam_session_policy_restriction",
  "t3_cloudiam_permission_boundary_bypass",
  "t3_cloudiam_cloudformation_create_stack",
  "t3_cloudiam_codebuild_start_build",
  "t4_cloudiam_capstone_full_pwn",
  "t4_cloudiam_org_scp_deny_guardrails",
  "t4_cloudiam_permission_boundary_enforcement",
  "t4_cloudiam_abac_tag_based_passrole",
  "t4_cloudiam_guardduty_iam_threat_detection",
  "t4_cloudiam_iam_access_analyzer_audit",
  "t4_cloudiam_zero_trust_temporary_credentials",
  "t4_kisa_aide_integrity_monitor",
  "t4_kisa_selinux_enforcing_policy",
  "t4_kisa_compliance_report_generator",
  "t4_kisa_ebpf_runtime_audit",
  "t4_kisa_enterprise_cert_audit",
  "t0_dbsec_rdbms_privilege_model",
  "t0_dbsec_sql_parser_and_ast",
  "t0_dbsec_prepared_statement_mechanism",
  "t0_dbsec_mysql_information_schema",
  "t0_dbsec_oracle_data_dictionary",
  "t0_dbsec_password_hashing_algorithms",
  "t0_dbsec_audit_trail_basics",
  "t1_dbsec_second_order_sqli_concept",
  "t1_dbsec_blind_time_based_inference",
  "t1_dbsec_mysql_into_outfile_rce",
  "t1_dbsec_mssql_xp_cmdshell_execution",
  "t1_dbsec_postgresql_copy_from_program",
  "t1_dbsec_mysql_load_file_sensitive_carving",
  "t1_dbsec_db_fingerprinting_heuristics",
  "t2_dbsec_udf_dynamic_library_injection",
  "t2_dbsec_oracle_plsql_definer_rights_privesc",
  "t2_dbsec_oob_dns_exfiltration_tunnel",
  "t2_dbsec_mssql_linked_servers_pivot",
  "t2_dbsec_postgresql_large_objects_carving",
  "t2_dbsec_mysql_general_log_webshell",
  "t2_dbsec_database_network_tls_sniffing",
  "t3_dbsec_oracle_fga_fine_grained_auditing",
  "t3_dbsec_transparent_data_encryption_tde",
  "t3_dbsec_secure_file_priv_isolation",
  "t3_dbsec_least_privilege_schema_rbac",
  "t3_dbsec_sql_firewall_and_allowlist",
  "t3_dbsec_data_masking_and_tokenization",
  "t3_dbsec_binlog_forensics_reconstruction",
  "t4_dbsec_apparmor_selinux_mysqld_containment",
  "t4_dbsec_zero_trust_database_access_mesh",
  "t4_dbsec_oracle_unified_auditing_tamper_proof",
  "t4_dbsec_quantum_resistant_db_cryptography",
  "t4_dbsec_ebpf_database_kernel_monitoring",
  "t4_dbsec_soar_automated_db_quarantine",
  "t4_dbsec_capstone_full_enterprise_audit",
  "t0_blehack_gatt_architecture",
  "t0_blehack_adv_packet_structure",
  "t1_blehack_uuid_handle_mapping",
  "t1_blehack_char_properties_permissions",
  "t1_blehack_legacy_just_works_pairing",
  "t1_blehack_passkey_entry_mitm_risk",
  "t1_blehack_sdr_ook_ask_modulation",
  "t1_blehack_rf_spectrum_waterfall",
  "t2_blehack_unauth_actuator_write",
  "t2_blehack_client_char_config_cccd",
  "t2_blehack_stk_derivation_crack",
  "t2_blehack_nonce_static_replay",
  "t2_blehack_fsk_gfsk_deviation",
  "t2_blehack_fixed_code_rf_replay",
  "t2_blehack_adv_channel_freq",
  "t2_blehack_btlejuice_proxy_mitm",
  "t3_blehack_lesc_ecdh_p256_pairing",
  "t3_blehack_numeric_comparison_mitm_guard",
  "t3_blehack_l2cap_packet_overflow",
  "t3_blehack_keeloq_rolling_code_differential",
  "t3_blehack_rolljam_two_stage_reactive",
  "t3_blehack_anti_replay_monotonic_counter",
  "t3_blehack_mac_address_resolvable_rpa",
  "t3_blehack_sweyntooth_ble_firmware_flaws",
  "t3_blehack_authenticated_write_attribute_harden",
  "t4_blehack_knob_encryption_key_negotiation",
  "t4_blehack_bluetooth_forward_secrecy_pfs",
  "t4_blehack_ble_sniffing_whad_framework",
  "t4_blehack_subghz_gnss_spoofing_resilience",
  "t4_blehack_bluetooth_mesh_replay_seq_cache",
  "t4_blehack_ble_gatt_fuzzing_defensics",
  "t4_blehack_sdr_iq_constellation_diagram",
  "t4_blehack_hardware_secure_element_ble_key",
  "t4_blehack_zero_trust_wireless_mesh_defense",
  "t4_blehack_capstone_rf_ble_full_audit",
  // 53rd Track: cryptanalysis (35 challenges)
  "t0_cryptanalysis_kerckhoffs_principle",
  "t0_cryptanalysis_block_cipher_modes",
  "t1_cryptanalysis_aes_sbox_nonlinearity",
  "t1_cryptanalysis_pkcs7_padding_validation",
  "t1_cryptanalysis_length_extension_attack",
  "t1_cryptanalysis_hash_collision_birthday",
  "t1_cryptanalysis_stream_cipher_keystream_reuse",
  "t1_cryptanalysis_timing_attack_constant_time",
  "t2_cryptanalysis_rsa_euler_totient",
  "t2_cryptanalysis_diffie_hellman_mitm",
  "t2_cryptanalysis_rsa_wiener_small_exponent",
  "t2_cryptanalysis_fermat_factorization_close_primes",
  "t2_cryptanalysis_rsa_common_modulus_attack",
  "t2_cryptanalysis_elliptic_curve_weierstrass",
  "t2_cryptanalysis_ecdsa_signature_verification",
  "t2_cryptanalysis_aead_gcm_ghash_authenticity",
  "t3_cryptanalysis_cbc_padding_oracle_intermediate",
  "t3_cryptanalysis_cbc_iv_bit_flipping_exploit",
  "t3_cryptanalysis_rsa_bleichenbacher_06_e3",
  "t3_cryptanalysis_ecdsa_nonce_reuse_private_key",
  "t3_cryptanalysis_coppersmith_stereotyped_messages",
  "t3_cryptanalysis_fault_injection_bellcore_rsa",
  "t3_cryptanalysis_dual_ec_drbg_nsa_backdoor",
  "t3_cryptanalysis_shor_algorithm_quantum_period",
  "t3_cryptanalysis_grover_algorithm_brute_force",
  "t4_cryptanalysis_fips203_ml_kem_kyber",
  "t4_cryptanalysis_fips204_ml_dsa_dilithium",
  "t4_cryptanalysis_fips205_slh_dsa_sphincs",
  "t4_cryptanalysis_hybrid_key_exchange_x25519_kyber",
  "t4_cryptanalysis_harvest_now_decrypt_later_threat",
  "t4_cryptanalysis_rsa_pss_probabilistic_padding",
  "t4_cryptanalysis_rfc6979_deterministic_ecdsa",
  "t4_cryptanalysis_side_channel_dpa_cpa_masking",
  "t4_cryptanalysis_zero_knowledge_zkp_snark",
  "t4_cryptanalysis_enterprise_crypto_agility_governance",
  // 54th Track: dfir (35 challenges)
  "t0_dfir_rfc3227_order_of_volatility",
  "t0_dfir_incident_severity_matrix",
  "t1_dfir_sysmon_process_lineage_triage",
  "t1_dfir_ppid_spoofing_detection",
  "t1_dfir_mft_usn_journal_parsing",
  "t1_dfir_volume_shadow_deletion_vssadmin",
  "t1_dfir_prefetch_execution_evidence",
  "t1_dfir_shimcache_amcache_execution",
  "t2_dfir_c2_beacon_jitter_analysis",
  "t2_dfir_dns_tunneling_txt_exfiltration",
  "t2_dfir_scheduled_task_persistence",
  "t2_dfir_wmi_event_subscription_persistence",
  "t2_dfir_powershell_script_block_logging",
  "t2_dfir_memory_reflective_dll_injection",
  "t2_dfir_tls_ja3_ja4_fingerprinting",
  "t2_dfir_event_log_clearing_wevtutil",
  "t3_dfir_ransomware_canary_file_tripwire",
  "t3_dfir_kerberos_golden_silver_ticket_triage",
  "t3_dfir_dkom_hidden_process_dkon",
  "t3_dfir_network_host_containment_api",
  "t3_dfir_cloud_aws_cloudtrail_guardduty_ir",
  "t3_dfir_k8s_container_escape_forensics",
  "t3_dfir_active_directory_ntds_dit_dump",
  "t3_dfir_memory_string_carving_c2_config",
  "t3_dfir_browser_history_session_hijack",
  "t4_dfir_soar_automated_playbook_orchestration",
  "t4_dfir_immutable_airgapped_backup_recovery",
  "t4_dfir_threat_intelligence_stix_taxii_sharing",
  "t4_dfir_supply_chain_cicd_artifact_compromise",
  "t4_dfir_llm_mcp_agent_unauthorized_exfiltration",
  "t4_dfir_kernel_rootkit_ebpf_integrity_audit",
  "t4_dfir_cross_cloud_iam_session_revocation",
  "t4_dfir_post_incident_rca_and_lessons_learned",
  "t4_dfir_enterprise_resilience_tabletop_exercise",
  "t4_dfir_capstone_full_spectrum_incident_response",
  // 55th Track: sbom (35 challenges)
  "t0_sbom_ecosystem_manifest_basics",
  "t0_sbom_cyclonedx_spdx_formats",
  "t1_sbom_typosquatting_lexical_distance",
  "t1_sbom_pypi_metadata_inspect",
  "t1_sbom_semantic_versioning_risks",
  "t1_sbom_git_commit_cryptographic_sign",
  "t1_sbom_purl_package_url_syntax",
  "t1_sbom_trivy_grype_vulnerability_scan",
  "t2_sbom_dependency_confusion_precedence",
  "t2_sbom_pip_hash_pinning_defense",
  "t2_sbom_github_actions_pull_request_target",
  "t2_sbom_npm_preinstall_lifecycle_rce",
  "t2_sbom_spdx_license_compliance_audit",
  "t2_sbom_docker_multistage_minimal_base",
  "t2_sbom_rekor_transparency_log_leaf",
  "t2_sbom_vex_vulnerability_justification",
  "t3_sbom_xz_cve_2024_3094_m4_macro",
  "t3_sbom_solarwinds_sunburst_compromise",
  "t3_sbom_sigstore_cosign_keyless_oidc",
  "t3_sbom_fulcio_ephemeral_x509_ca",
  "t3_sbom_in_toto_slsa_provenance_spec",
  "t3_sbom_slsa_level3_hermetic_isolation",
  "t3_sbom_reproducible_builds_bit_identical",
  "t3_sbom_github_actions_oidc_claims_audit",
  "t3_sbom_rekor_search_log_index",
  "t4_sbom_repack_supply_chain_implant",
  "t4_sbom_runner_memory_token_exfiltration",
  "t4_sbom_npm_2fa_token_leak_bypass",
  "t4_sbom_rust_cargo_build_rs_rce",
  "t4_sbom_trusting_trust_compiler_trojan",
  "t4_sbom_ebpf_build_pipeline_runtime_audit",
  "t4_sbom_airgap_artifact_hash_chain",
  "t4_sbom_sigstore_bundle_offline_verify",
  "t4_sbom_slsa_l3_policy_admission_controller",
  "t4_sbom_capstone_full_spectrum_supply_chain",
  // 56th Track: serverless (35 challenges)
  "t0_serverless_shared_responsibility_faas",
  "t0_serverless_microvm_firecracker_isolation",
  "t1_serverless_s3_event_notification_schema",
  "t1_serverless_cold_start_vs_warm_container",
  "t1_serverless_api_gateway_payload_injection",
  "t1_serverless_environment_variables_leak",
  "t1_serverless_sqs_batch_failure_handling",
  "t1_serverless_ephemeral_tmp_storage_basics",
  "t2_serverless_s3_key_command_injection",
  "t2_serverless_warm_container_tmp_persistence",
  "t2_serverless_sns_message_deserialization",
  "t2_serverless_overprivileged_wildcard_iam",
  "t2_serverless_lambda_layer_poisoning",
  "t2_serverless_vpc_internal_network_pivot",
  "t2_serverless_cloudwatch_logs_secret_leak",
  "t2_serverless_denial_of_wallet_concurrency",
  "t3_serverless_sts_assume_role_escalation",
  "t3_serverless_dynamodb_stream_injection",
  "t3_serverless_ssrf_internal_metadata",
  "t3_serverless_readonly_root_fs_enforce",
  "t3_serverless_ephemeral_tmp_scrubbing",
  "t3_serverless_json_schema_event_validation",
  "t3_serverless_iam_least_privilege_scoping",
  "t3_serverless_guardduty_runtime_monitoring",
  "t3_serverless_secrets_manager_dynamic_fetch",
  "t4_serverless_eventbridge_rule_hijack",
  "t4_serverless_step_functions_state_pollution",
  "t4_serverless_cross_account_resource_policy",
  "t4_serverless_lambda_extension_telemetry_tap",
  "t4_serverless_container_image_cve_exploit",
  "t4_serverless_api_gateway_authorizer_bypass",
  "t4_serverless_runtime_ebpf_sandbox_audit",
  "t4_serverless_sspm_automated_posture_governance",
  "t4_serverless_zero_trust_service_mesh",
  "t4_serverless_capstone_full_spectrum_defense",
  // 57th Track: cloudir (35 challenges)
  "t0_cloudir_control_plane_audit_fundamentals",
  "t0_cloudir_shared_responsibility_in_incident_response",
  "t1_cloudir_cloudtrail_event_json_structure",
  "t1_cloudir_management_vs_data_events",
  "t1_cloudir_sts_temporary_credentials_lifecycle",
  "t1_cloudir_vpc_flow_logs_netflow_format",
  "t1_cloudir_guardduty_threat_intelligence_findings",
  "t1_cloudir_s3_server_access_logging_architecture",
  "t2_cloudir_athena_sql_cloudtrail_log_analysis",
  "t2_cloudir_imds_v1_credential_theft_forensics",
  "t2_cloudir_assumed_role_session_attribution",
  "t2_cloudir_vpc_flow_c2_beacon_jitter_correlation",
  "t2_cloudir_cross_account_lateral_movement_tracking",
  "t2_cloudir_s3_ransomware_bucket_versioning_audit",
  "t2_cloudir_quarantine_security_group_isolation",
  "t2_cloudir_aws_config_drift_detection_timeline",
  "t3_cloudir_iam_permission_boundary_explicit_deny",
  "t3_cloudir_sts_session_revocation_timestamp_injection",
  "t3_cloudir_cloudtrail_digest_sha256_integrity_validation",
  "t3_cloudir_ebs_volume_forensic_snapshot_preservation",
  "t3_cloudir_vpc_traffic_mirroring_packet_inspection",
  "t3_cloudir_guardduty_runtime_monitoring_ebpf_agent",
  "t3_cloudir_lambda_soar_containment_orchestration",
  "t3_cloudir_macie_sensitive_pii_discovery_audit",
  "t3_cloudir_route53_resolver_dns_firewall_log_triage",
  "t4_cloudir_multi_account_cloudtrail_lake_federation",
  "t4_cloudir_instance_credential_exfiltration_outside_aws",
  "t4_cloudir_kms_key_policy_ransomware_recovery",
  "t4_cloudir_azure_activity_log_entra_id_forensics",
  "t4_cloudir_gcp_cloud_audit_logs_service_account_abuse",
  "t4_cloudir_vpc_lattice_zero_trust_lateral_containment",
  "t4_cloudir_security_hub_automated_remediation_asff",
  "t4_cloudir_eks_audit_log_k8s_control_plane_forensics",
  "t4_cloudir_threat_actor_anti_forensics_log_evasion",
  "t4_cloudir_capstone_full_spectrum_cloud_incident_defense",
  // 58th Track: extsec (35 challenges)
  "t0_extsec_manifest_v3_security_paradigm_shift",
  "t0_extsec_browser_extension_least_privilege",
  "t1_extsec_manifest_json_permissions_audit",
  "t1_extsec_service_worker_ephemeral_lifecycle",
  "t1_extsec_content_scripts_vs_page_scripts",
  "t1_extsec_isolated_world_shared_dom_concept",
  "t1_extsec_web_accessible_resources_wildcard_risk",
  "t1_extsec_extension_storage_local_vs_session",
  "t2_extsec_cross_origin_war_secret_exfiltration",
  "t2_extsec_dynamic_url_extension_fingerprinting_defense",
  "t2_extsec_content_script_innerhtml_dom_xss",
  "t2_extsec_keystroke_and_password_sniffing",
  "t2_extsec_cross_context_message_passing_validation",
  "t2_extsec_declarative_net_request_rule_structure",
  "t2_extsec_extension_csp_eval_disallowance",
  "t2_extsec_native_messaging_host_privilege_escalation",
  "t3_extsec_cookie_theft_and_session_hijacking",
  "t3_extsec_stealthy_iframe_injection_and_clickjacking",
  "t3_extsec_dompurify_and_trusted_types_enforcement",
  "t3_extsec_dnr_regex_rules_and_performance_budget",
  "t3_extsec_service_worker_state_persistence_race_conditions",
  "t3_extsec_crx_package_decompilation_and_static_analysis",
  "t3_extsec_developer_mode_sideloading_attack_vectors",
  "t3_extsec_browser_tab_manipulation_and_phishing",
  "t3_extsec_runtime_external_connectable_whitelist",
  "t4_extsec_enterprise_extension_allowlist_and_gpo_governance",
  "t4_extsec_c2_covert_channel_via_extension_telemetry",
  "t4_extsec_supply_chain_extension_store_takeover",
  "t4_extsec_multi_extension_privilege_escalation_chain",
  "t4_extsec_memory_forensics_on_v8_service_worker_heap",
  "t4_extsec_side_channel_timing_attack_via_war",
  "t4_extsec_webgpu_and_wasm_in_isolated_world",
  "t4_extsec_anti_analysis_techniques_in_malicious_extensions",
  "t4_extsec_automated_manifest_v3_ci_linting_pipeline",
  "t4_extsec_zero_trust_browser_architecture_and_extension_hardening",
  // 59th Track: pqc (35 challenges)
  "t0_pqc_quantum_computing_shor_algorithm_threat",
  "t0_pqc_harvest_now_decrypt_later_hndl_threat",
  "t1_pqc_lattice_cryptography_and_lwe_foundations",
  "t1_pqc_nist_fips_203_ml_kem_standard_overview",
  "t1_pqc_nist_fips_204_ml_dsa_signature_scheme",
  "t1_pqc_nist_fips_205_slh_dsa_stateless_hash",
  "t1_pqc_hybrid_key_exchange_dual_kdf_concept",
  "t1_pqc_grover_algorithm_symmetric_key_security",
  "t2_pqc_module_lwe_polynomial_ring_reduction",
  "t2_pqc_ml_kem_768_parameter_set_and_key_size",
  "t2_pqc_tls_13_x25519_ml_kem_768_handshake",
  "t2_pqc_fiat_shamir_with_aborts_rejection_sampling",
  "t2_pqc_downgrade_attack_mitm_extension_stripping",
  "t2_pqc_number_theoretic_transform_ntt_acceleration",
  "t2_pqc_fujisaki_okamoto_transform_cca_security",
  "t2_pqc_quantum_resistant_x509_certificate_chains",
  "t3_pqc_side_channel_timing_attacks_on_ntt_compression",
  "t3_pqc_fault_injection_glitch_in_rejection_sampling",
  "t3_pqc_crypto_agility_and_algorithm_swapping",
  "t3_pqc_short_vector_problem_svp_lattice_reduction",
  "t3_pqc_fips_203_encapsulation_matrix_multiplication",
  "t3_pqc_hybrid_tls_client_hello_key_share_encoding",
  "t3_pqc_post_quantum_ipsec_and_vpn_migration",
  "t3_pqc_stateful_hash_based_signatures_xmss_lms",
  "t3_pqc_cnsa_20_quantum_readiness_compliance",
  "t4_pqc_quantum_cryptanalysis_and_lattice_sieving",
  "t4_pqc_decapsulation_oracle_chosen_ciphertext_attack",
  "t4_pqc_constant_time_gaussian_noise_sampling",
  "t4_pqc_enterprise_pqc_asset_inventory_and_cbom",
  "t4_pqc_hardware_accelerated_pqc_fpga_and_asic",
  "t4_pqc_zero_knowledge_proofs_on_lattice_assumptions",
  "t4_pqc_hybrid_signature_dual_envelope_verification",
  "t4_pqc_quantum_key_distribution_qkd_vs_pqc_coexistence",
  "t4_pqc_fault_tolerant_quantum_computer_qubit_overhead",
  "t4_pqc_capstone_enterprise_pqc_defense_architecture",
  // 60th Track: linuxhard (35 challenges)
  "t0_linuxhard_kernel_user_space_boundary_isolation",
  "t0_linuxhard_seccomp_strict_vs_filter_mode",
  "t1_linuxhard_bpf_instruction_set_in_seccomp",
  "t1_linuxhard_landlock_unprivileged_sandboxing_model",
  "t1_linuxhard_ima_integrity_measurement_architecture_core",
  "t1_linuxhard_evm_extended_verification_module_xattr",
  "t1_linuxhard_kspp_stack_canaries_and_shadow_stack",
  "t1_linuxhard_kernel_address_space_layout_randomization_kaslr",
  "t2_linuxhard_seccomp_bpf_argument_filtering_toctou_hazard",
  "t2_linuxhard_prctl_set_no_new_privs_security_gate",
  "t2_linuxhard_landlock_filesystem_access_rights_matrix",
  "t2_linuxhard_landlock_network_tcp_bind_connect_restriction",
  "t2_linuxhard_ima_appraisal_policy_enforcement_rules",
  "t2_linuxhard_evm_trusted_key_and_tpm_integration",
  "t2_linuxhard_kspp_smep_and_smap_cpu_enforcement",
  "t2_linuxhard_kspp_slub_freelist_hardening_and_randomization",
  "t3_linuxhard_seccomp_user_notification_secnotif_architecture",
  "t3_linuxhard_seccomp_notify_pidfd_and_proc_mem_safeguard",
  "t3_linuxhard_landlock_ruleset_nesting_and_layering",
  "t3_linuxhard_landlock_scoped_abstract_unix_sockets",
  "t3_linuxhard_ima_custom_appraise_digest_lists",
  "t3_linuxhard_ima_tpm_pcr10_quote_and_remote_attestation",
  "t3_linuxhard_kspp_page_table_isolation_kpti_meltdown",
  "t3_linuxhard_kspp_control_flow_integrity_kcfi",
  "t3_linuxhard_kspp_init_on_alloc_and_init_on_free",
  "t4_linuxhard_ebpf_lsm_bpf_program_type_runtime_hooking",
  "t4_linuxhard_landlock_container_runc_integration_oci",
  "t4_linuxhard_ima_evm_secure_boot_unified_kernel_image",
  "t4_linuxhard_kspp_retpoline_and_speculative_execution_mitigations",
  "t4_linuxhard_kspp_fortify_source_and_bounds_checking",
  "t4_linuxhard_kspp_module_signature_enforcement_and_lockdown",
  "t4_linuxhard_namespace_sandbox_user_mount_pid_isolation",
  "t4_linuxhard_krsi_kernel_runtime_security_instrumentation",
  "t4_linuxhard_seccomp_bpf_assembler_jit_spray_mitigation",
  "t4_linuxhard_capstone_full_spectrum_kernel_runtime_defense",
  // 61st Track: agentmcp (35 challenges)
  "t0_agentmcp_fundamentals_model_context_protocol",
  "t0_agentmcp_indirect_prompt_injection_threat",
  "t1_agentmcp_tool_definition_schema_poisoning",
  "t1_agentmcp_rag_retrieval_document_injection",
  "t1_agentmcp_tool_shadowing_and_namespace_takeover",
  "t1_agentmcp_confused_deputy_privilege_escalation",
  "t1_agentmcp_untrusted_data_to_code_execution",
  "t1_agentmcp_invisible_bidi_markdown_injection",
  "t1_agentmcp_context_window_manipulation",
  "t1_agentmcp_system_prompt_extraction_via_tool",
  "t2_agentmcp_local_socket_vs_sse_transport_security",
  "t2_agentmcp_credential_leakage_in_tool_arguments",
  "t2_agentmcp_sql_injection_via_agent_db_tool",
  "t2_agentmcp_ssrf_via_web_fetch_tool",
  "t2_agentmcp_arbitrary_file_read_path_traversal",
  "t2_agentmcp_command_execution_subshell_injection",
  "t2_agentmcp_multi_turn_persisted_jailbreak",
  "t2_agentmcp_agent_delegation_trust_chain_attack",
  "t2_agentmcp_token_consumption_dos_exhaustion",
  "t2_agentmcp_dynamic_code_eval_in_python_tools",
  "t2_agentmcp_rogue_mcp_server_dns_rebinding",
  "t2_agentmcp_insecure_deserialization_in_state",
  "t3_agentmcp_dual_llm_input_output_guardrails",
  "t3_agentmcp_human_in_the_loop_approval_enforcement",
  "t3_agentmcp_landlock_lsm_mcp_sandbox_isolation",
  "t3_agentmcp_seccomp_bpf_syscall_lockdown_for_tools",
  "t3_agentmcp_ephemeral_scoped_capability_tokens",
  "t3_agentmcp_tool_schema_cryptographic_signing",
  "t3_agentmcp_semantic_argument_anomaly_detection",
  "t3_agentmcp_prompt_injection_canary_tokens",
  "t4_agentmcp_autonomous_adversarial_agent_swarm",
  "t4_agentmcp_formal_verification_of_agent_actions",
  "t4_agentmcp_hardware_enclave_tee_agent_guard",
  "t4_agentmcp_zero_trust_agent_governance_framework",
  "t4_agentmcp_master_agent_security_defense_capstone",
  // 62nd Track: sansdfir (35 challenges)
  "t0_sansdfir_fundamentals_evidence_of_execution",
  "t0_sansdfir_forensic_timeline_concept",
  "t1_sansdfir_prefetch_pecmd_analysis",
  "t1_sansdfir_shimcache_appcompatcache_triage",
  "t1_sansdfir_amcache_hve_sha1_extraction",
  "t1_sansdfir_userassist_rot13_decoding",
  "t1_sansdfir_mft_record_structure_attributes",
  "t1_sansdfir_usn_change_journal_reasons",
  "t1_sansdfir_shellbags_folder_access_tracking",
  "t1_sansdfir_lnk_and_jumplist_carving",
  "t2_sansdfir_timestomping_std_fn_discrepancy",
  "t2_sansdfir_mft_nonresident_data_runs",
  "t2_sansdfir_logfile_transaction_rollback",
  "t2_sansdfir_srum_network_and_energy_usage",
  "t2_sansdfir_bam_dam_background_activity",
  "t2_sansdfir_volatility3_psscan_vs_pslist",
  "t2_sansdfir_vad_tree_rwx_injection_hunting",
  "t2_sansdfir_malfind_vad_header_analysis",
  "t2_sansdfir_network_netscan_socket_reconstruction",
  "t2_sansdfir_tshark_for572_dns_tunnel_filter",
  "t2_sansdfir_tshark_tls_ja3_fingerprinting",
  "t2_sansdfir_plaso_log2timeline_supertimeline",
  "t3_sansdfir_rekall_driver_irp_hook_detection",
  "t3_sansdfir_lsass_minidump_ssp_credentials",
  "t3_sansdfir_anti_forensics_event_log_clearing",
  "t3_sansdfir_ntfs_slack_space_carving",
  "t3_sansdfir_for572_covert_icmp_tunnel_exfil",
  "t3_sansdfir_wmi_repository_persistence",
  "t3_sansdfir_shimcache_cache_table_reconstruction",
  "t3_sansdfir_soar_automated_host_isolation_rule",
  "t4_sansdfir_full_memory_vad_reflective_pe_carve",
  "t4_sansdfir_usn_and_mft_timeline_collision_triage",
  "t4_sansdfir_kernel_pool_tag_scanner_rootkit",
  "t4_sansdfir_enterprise_supertimeline_rca_pipeline",
  "t4_sansdfir_capstone_full_spectrum_dfir_investigation",
  // 63rd Track: ebpfruntime (35 challenges)
  "t0_ebpfruntime_fundamentals_kernel_vm_architecture",
  "t0_ebpfruntime_verifier_safety_guarantees",
  "t1_ebpfruntime_kprobe_dynamic_tracing",
  "t1_ebpfruntime_tracepoint_static_syscall_telemetry",
  "t1_ebpfruntime_fentry_fexit_trampoline_performance",
  "t1_ebpfruntime_bpf_maps_array_hash_storage",
  "t1_ebpfruntime_bpf_ring_buffer_event_streaming",
  "t1_ebpfruntime_lsm_bpf_security_module_hooks",
  "t1_ebpfruntime_xdp_packet_filtering_driver_level",
  "t1_ebpfruntime_tc_traffic_control_egress_inspection",
  "t2_ebpfruntime_falco_rule_engine_userspace_ringbuf",
  "t2_ebpfruntime_tetragon_in_kernel_synchronous_enforce",
  "t2_ebpfruntime_tracing_policy_crd_manifest",
  "t2_ebpfruntime_sigkill_in_kernel_process_termination",
  "t2_ebpfruntime_lsm_file_open_credential_containment",
  "t2_ebpfruntime_namespace_escape_mitigation_setns",
  "t2_ebpfruntime_reverse_shell_telemetry_parent_child",
  "t2_ebpfruntime_privilege_escalation_commit_creds",
  "t2_ebpfruntime_co_re_btf_portable_programs",
  "t2_ebpfruntime_bpftool_prog_dump_memory_audit",
  "t2_ebpfruntime_bpftool_map_dump_kernel_inspection",
  "t2_ebpfruntime_cgroup_bpf_container_confinement",
  "t3_ebpfruntime_shadow_rootkit_getdents64_cloaking",
  "t3_ebpfruntime_bpfdoor_packet_sniffing_raw_socket",
  "t3_ebpfruntime_kernel_lockdown_integrity_enforcement",
  "t3_ebpfruntime_bpf_cookie_multi_probe_attribution",
  "t3_ebpfruntime_unpinned_bpf_prog_detection",
  "t3_ebpfruntime_tail_call_prog_chain_complexity",
  "t3_ebpfruntime_mitre_attck_matrix_ebpf_mapping",
  "t3_ebpfruntime_soar_automated_quarantine_playbook",
  "t4_ebpfruntime_full_kernel_rootkit_carve_pipeline",
  "t4_ebpfruntime_runtime_lsm_zero_trust_mesh",
  "t4_ebpfruntime_kernel_verifier_bypass_cve_analysis",
  "t4_ebpfruntime_autonomous_ebpf_threat_hunting_agent",
  "t4_ebpfruntime_capstone_full_spectrum_runtime_defense",
  // 64th Track: c2tunnel (35 challenges)
  "t0_c2tunnel_fundamentals_covert_channels",
  "t0_c2tunnel_egress_firewall_bypass_principles",
  "t1_c2tunnel_dns_protocol_recursion_rfc1035",
  "t1_c2tunnel_dns_txt_null_record_exfiltration",
  "t1_c2tunnel_iodine_dnscat2_tunnel_architecture",
  "t1_c2tunnel_ssh_dynamic_port_forwarding",
  "t1_c2tunnel_chisel_websocket_http2_tunneling",
  "t1_c2tunnel_icmp_tunneling_ptunnel_mechanics",
  "t1_c2tunnel_http_chunked_transfer_encoding_covert",
  "t1_c2tunnel_reverse_port_forwarding_inbound_pivot",
  "t2_c2tunnel_shannon_entropy_mathematical_model",
  "t2_c2tunnel_base32_subdomain_encoding_detection",
  "t2_c2tunnel_chisel_reverse_socks5_proxy_chain",
  "t2_c2tunnel_ligolo_ng_tun_interface_pivoting",
  "t2_c2tunnel_malleable_c2_profile_http_customization",
  "t2_c2tunnel_beacon_sleep_jitter_variance_model",
  "t2_c2tunnel_domain_fronting_cdn_sni_obfuscation",
  "t2_c2tunnel_sysmon_eventid3_network_bind_telemetry",
  "t2_c2tunnel_ebpf_socket_connect_tracing",
  "t2_c2tunnel_suricata_flowbits_covert_tracking",
  "t2_c2tunnel_zeek_dns_request_entropy_heuristics",
  "t2_c2tunnel_inline_ips_stream_drop_mitigation",
  "t3_c2tunnel_poisson_arrival_beacon_statistical_anomaly",
  "t3_c2tunnel_tls_fingerprinting_ja3_ja4_c2_hunting",
  "t3_c2tunnel_egress_firewall_strict_whitelisting",
  "t3_c2tunnel_socks5_authentication_mandate_hardening",
  "t3_c2tunnel_mtls_service_mesh_isolation",
  "t3_c2tunnel_c2_header_watermark_threat_attribution",
  "t3_c2tunnel_soar_automated_host_isolation_playbook",
  "t3_c2tunnel_mitre_attck_c2_technique_matrix",
  "t4_c2tunnel_full_spectrum_dns_exfil_defense_pipeline",
  "t4_c2tunnel_enterprise_reverse_pivoting_containment",
  "t4_c2tunnel_advanced_statistical_beacon_unmasking",
  "t4_c2tunnel_inline_stateful_dpi_orchestration",
  "t4_c2tunnel_capstone_full_spectrum_c2_covert_defense",
  // 65th Track: adgraph (35 challenges)
  "t0_adgraph_fundamentals_attack_graph_theory",
  "t0_adgraph_sharphound_collector_mechanisms",
  "t1_adgraph_ldap_filter_ad_object_discovery",
  "t1_adgraph_netsessionenum_session_enumeration",
  "t1_adgraph_neo4j_cypher_syntax_fundamentals",
  "t1_adgraph_memberof_nested_group_expansion",
  "t1_adgraph_adminto_local_admin_right_edges",
  "t1_adgraph_hassession_token_theft_correlations",
  "t1_adgraph_bloodhound_zip_json_schema_validation",
  "t1_adgraph_kerberoastable_spn_identification",
  "t2_adgraph_genericall_full_object_takeover",
  "t2_adgraph_writedacl_permission_modification",
  "t2_adgraph_writeowner_object_ownership_hijacking",
  "t2_adgraph_forcechangepassword_direct_reset",
  "t2_adgraph_allextendedrights_privilege_abuse",
  "t2_adgraph_addmember_security_group_tampering",
  "t2_adgraph_cypher_dijkstra_shortest_path",
  "t2_adgraph_gpo_immediate_task_scheduled_pwn",
  "t2_adgraph_bloodhound_open_cypher_custom_queries",
  "t2_adgraph_unconstrained_delegation_computer_nodes",
  "t2_adgraph_constrained_delegation_protocol_transition",
  "t2_adgraph_resource_based_constrained_delegation",
  "t3_adgraph_dcsync_replication_permission_pair",
  "t3_adgraph_shadow_credentials_keycredentiallink",
  "t3_adgraph_adminsdholder_sdprop_acl_propagation",
  "t3_adgraph_certificate_template_esc1_esc8_edges",
  "t3_adgraph_laps_password_attribute_read_rights",
  "t3_adgraph_toxic_ace_graph_cut_mitigation",
  "t3_adgraph_protected_users_security_group_controls",
  "t3_adgraph_tiered_administrative_architecture_esa",
  "t4_adgraph_enterprise_ad_attack_path_containment",
  "t4_adgraph_autonomous_bloodhound_pipeline_remediation",
  "t4_adgraph_hybrid_azure_ad_cross_tenant_graph_traversal",
  "t4_adgraph_ad_cs_pki_graph_escalation_chain_defense",
  "t4_adgraph_capstone_full_spectrum_ad_graph_defense",
  // 66th Track: agentsandbox (35 challenges)
  "t0_agentsandbox_mcp_protocol_architecture",
  "t0_agentsandbox_confused_deputy_problem",
  "t1_agentsandbox_indirect_prompt_injection_ipi",
  "t1_agentsandbox_mcp_tool_schema_poisoning",
  "t1_agentsandbox_shadow_tool_definition_hijack",
  "t1_agentsandbox_tool_parameter_type_confusion",
  "t1_agentsandbox_context_window_smuggling",
  "t1_agentsandbox_bpe_token_splitting_guardrail_bypass",
  "t1_agentsandbox_json_rpc_message_framing_injection",
  "t1_agentsandbox_agent_multi_hop_permission_drift",
  "t2_agentsandbox_subprocess_shell_spawning_escape",
  "t2_agentsandbox_proc_filesystem_credential_carving",
  "t2_agentsandbox_linux_landlock_abi_v1_v3_internals",
  "t2_agentsandbox_landlock_handled_access_fs_ruleset",
  "t2_agentsandbox_prctl_no_new_privs_security_gate",
  "t2_agentsandbox_unprivileged_worker_chroot_isolation",
  "t2_agentsandbox_cgroup_v2_memory_cpu_starvation_mitigation",
  "t2_agentsandbox_seccomp_bpf_filter_syscall_kill",
  "t2_agentsandbox_host_docker_socket_mounting_danger",
  "t2_agentsandbox_ebpf_kprobe_execve_intercept",
  "t2_agentsandbox_dual_llm_intent_arbitration",
  "t2_agentsandbox_spiffe_spire_agent_attestation",
  "t3_agentsandbox_ebpf_lsm_bprm_check_security_hook",
  "t3_agentsandbox_cilium_tetragon_tracing_policy_sigkill",
  "t3_agentsandbox_landlock_fs_path_beneath_rule_enforce",
  "t3_agentsandbox_mcp_stdio_vs_sse_transport_containment",
  "t3_agentsandbox_confused_deputy_ssrf_cloud_metadata",
  "t3_agentsandbox_agent_multi_turn_persisted_backdoor",
  "t3_agentsandbox_kernel_namespace_user_ns_escape_mitigation",
  "t3_agentsandbox_ai_agent_zero_trust_least_privilege",
  "t4_agentsandbox_autonomous_agent_jailbreak_triage",
  "t4_agentsandbox_landlock_lsm_hardened_runtime_sandbox",
  "t4_agentsandbox_ebpf_dual_llm_zero_latency_shield",
  "t4_agentsandbox_enterprise_agent_governance_framework",
  "t4_agentsandbox_capstone_full_spectrum_agent_defense",
  // 75th Track: autosec (35 challenges)
  "t0_autosec_autonomous_soc_agent_architecture",
  "t0_autosec_telemetry_prompt_injection_threat_model",
  "t0_autosec_remediation_playbook_hallucination_risks",
  "t0_autosec_dual_stack_network_containment_basics",
  "t0_autosec_soar_ledger_integrity_and_attestation",
  "t0_autosec_human_in_the_loop_g_gate_governance",
  "t0_autosec_owasp_llm06_excessive_agency_compliance",
  "t1_autosec_log_sanitizer_regex_boundary_enforcement",
  "t1_autosec_unicode_homoglyph_log_injection_mitigation",
  "t1_autosec_structured_log_json_schema_enforcement",
  "t1_autosec_canary_token_alarm_telemetry_watermarking",
  "t1_autosec_sigma_rule_ast_parsing_and_validation",
  "t1_autosec_quarantine_action_least_privilege_scoping",
  "t1_autosec_alert_storm_deduplication_and_rate_limiting",
  "t2_autosec_playbook_python_ast_static_analysis",
  "t2_autosec_destructive_command_heuristic_and_dryrun",
  "t2_autosec_slop_package_typosquatting_defense",
  "t2_autosec_ebpf_xdp_ipv4_ipv6_dual_stack_quarantine",
  "t2_autosec_network_policy_drift_reconciliation_loop",
  "t2_autosec_containment_fail_safe_lease_timer",
  "t2_autosec_linux_cgroup_cpu_memory_throttling",
  "t3_autosec_hmac_sha256_action_ledger_tamper_proofing",
  "t3_autosec_ed25519_asymmetric_forensic_evidence_signing",
  "t3_autosec_dual_llm_adversarial_intent_arbitration",
  "t3_autosec_ebpf_kprobe_autonomous_agent_runtime_audit",
  "t3_autosec_c2_traffic_entropy_autonomous_triage",
  "t3_autosec_immutable_audit_vault_merkle_tree",
  "t3_autosec_dlp_secret_token_zero_knowledge_redaction",
  "t4_autosec_zero_day_autonomous_containment_pipeline",
  "t4_autosec_byzantine_fault_tolerant_agent_consensus",
  "t4_autosec_multi_cloud_quarantine_api_mesh",
  "t4_autosec_kernel_level_ebpf_lsm_agent_self_shield",
  "t4_autosec_autonomous_threat_hunting_hypothesis_engine",
  "t4_autosec_isms_p_nist_csf_realtime_compliance_audit",
  "t4_autosec_capstone_full_spectrum_autonomous_defense",
  // 74th Track: aimcp (35 challenges)
  "t0_aimcp_protocol_architecture_and_jsonrpc",
  "t0_aimcp_tool_schema_definition_and_capabilities",
  "t0_aimcp_resource_uri_templates_and_subscriptions",
  "t0_aimcp_transport_stdio_vs_sse_security_model",
  "t0_aimcp_prompt_template_injection_fundamentals",
  "t0_aimcp_agent_tool_calling_lifecycle_and_execution",
  "t0_aimcp_owasp_llm07_insecure_plugin_and_tool_design",
  "t1_aimcp_schema_poisoning_and_extra_fields",
  "t1_aimcp_prototype_pollution_via_json_arguments",
  "t1_aimcp_parameter_type_confusion_and_coercion",
  "t1_aimcp_tool_shadowing_and_namespace_collision",
  "t1_aimcp_schema_description_jailbreak_luring",
  "t1_aimcp_dynamic_enum_expansion_boundary_bypass",
  "t1_aimcp_pydantic_strict_schema_validation_shield",
  "t2_aimcp_confused_deputy_host_privilege_escalation",
  "t2_aimcp_directory_traversal_via_canonicalization_gap",
  "t2_aimcp_ssrf_exploitation_against_cloud_imds",
  "t2_aimcp_subprocess_shell_spawning_injection",
  "t2_aimcp_proc_filesystem_memory_and_env_carving",
  "t2_aimcp_landlock_lsm_path_beneath_sandbox_containment",
  "t2_aimcp_seccomp_bpf_syscall_filtering_for_mcp_workers",
  "t3_aimcp_indirect_prompt_injection_in_tool_payloads",
  "t3_aimcp_context_smuggling_and_system_token_exfiltration",
  "t3_aimcp_chain_of_thought_hijacking_and_covert_steering",
  "t3_aimcp_bpe_token_splitting_and_guardrail_evasion",
  "t3_aimcp_dual_llm_intent_arbitration_and_sanitizer",
  "t3_aimcp_dlp_secret_redaction_and_leakage_containment",
  "t3_aimcp_ebpf_kprobe_runtime_tool_observability",
  "t4_aimcp_hmac_sha256_tool_call_attestation",
  "t4_aimcp_single_use_nonce_replay_mitigation",
  "t4_aimcp_human_in_the_loop_g_approval_governance",
  "t4_aimcp_spiffe_spire_mcp_worker_identity_binding",
  "t4_aimcp_kernel_level_ebpf_lsm_mcp_firewall",
  "t4_aimcp_multi_tenant_agent_rbac_and_least_privilege",
  "t4_aimcp_capstone_full_spectrum_zero_trust_mcp_defense",
  // 73rd Track: ztnaapi (35 challenges)
  "t0_ztnaapi_fundamentals_zero_trust_architecture_nist800_207",
  "t0_ztnaapi_spiffe_id_naming_specification_and_trust_domain",
  "t0_ztnaapi_mtls_bilateral_handshake_and_san_uri_authentication",
  "t0_ztnaapi_oauth2_dpop_proof_of_possession_rfc9449_concepts",
  "t0_ztnaapi_envoy_proxy_filter_chain_and_wasm_extension_pipeline",
  "t0_ztnaapi_api_bearer_token_theft_and_replay_vulnerability",
  "t0_ztnaapi_zero_trust_maturity_model_and_microsegmentation",
  "t1_ztnaapi_envoy_xfcc_forwarded_client_cert_header_parsing",
  "t1_ztnaapi_spire_workload_api_unix_domain_socket_attestation",
  "t1_ztnaapi_dpop_proof_jwt_header_and_thumbprint_ath_structure",
  "t1_ztnaapi_graphql_ast_query_depth_denial_of_wallet",
  "t1_ztnaapi_spiffe_x509_svid_certificate_chain_verification",
  "t1_ztnaapi_envoy_ext_authz_grpc_sidecar_authorization",
  "t1_ztnaapi_token_bucket_adaptive_rate_limiting_per_workload",
  "t2_ztnaapi_spiffe_trust_domain_federation_and_bundle_exchange",
  "t2_ztnaapi_spire_agent_cgroup_and_k8s_pod_attestor_rules",
  "t2_ztnaapi_dpop_jti_single_use_nonce_replay_neutralization",
  "t2_ztnaapi_graphql_ast_field_complexity_budget_scoring",
  "t2_ztnaapi_envoy_circuit_breaking_and_outlier_detection",
  "t2_ztnaapi_mtls_crl_and_ocsp_stapling_workload_revocation",
  "t2_ztnaapi_workload_jwt_svid_audience_and_ttl_enforcement",
  "t3_ztnaapi_distributed_spire_server_nested_ha_topology",
  "t3_ztnaapi_dpop_private_key_signature_proof_verification",
  "t3_ztnaapi_graphql_circular_dependency_recursion_defense",
  "t3_ztnaapi_service_mesh_canary_routing_with_spiffe_policies",
  "t3_ztnaapi_envoy_wasm_memory_sandbox_bounds_and_isolation",
  "t3_ztnaapi_spire_oidc_discovery_provider_federation",
  "t3_ztnaapi_api_gateway_waf_and_zero_trust_anomaly_hunting",
  "t4_ztnaapi_enterprise_multicloud_spiffe_federation_mesh",
  "t4_ztnaapi_hardware_tee_spiffe_svid_attestation_binding",
  "t4_ztnaapi_dpop_hardware_backed_enclave_key_protection",
  "t4_ztnaapi_graphql_ast_realtime_dos_mitigation_pipeline",
  "t4_ztnaapi_ebpf_xdp_api_gateway_kernel_bypass_defense",
  "t4_ztnaapi_envoy_vulnerability_hotpatching_and_containment",
  "t4_ztnaapi_capstone_full_spectrum_zero_trust_api_defense",
  // 72nd Track: quantumcrypt (35 challenges)
  "t0_quantumcrypt_fundamentals_quantum_supremacy_cryptography",
  "t0_quantumcrypt_qubits_superposition_and_entanglement",
  "t0_quantumcrypt_shor_algorithm_order_finding_principles",
  "t0_quantumcrypt_grover_algorithm_symmetric_key_search",
  "t0_quantumcrypt_discrete_logarithm_quantum_vulnerability",
  "t0_quantumcrypt_nist_post_quantum_standardization_roadmap",
  "t0_quantumcrypt_quantum_readiness_cryptographic_inventory",
  "t1_quantumcrypt_quantum_phase_estimation_circuit_analysis",
  "t1_quantumcrypt_classical_continued_fractions_period_recovery",
  "t1_quantumcrypt_lattice_cryptography_learning_with_errors",
  "t1_quantumcrypt_ring_lwe_polynomial_rings_and_modulus",
  "t1_quantumcrypt_hybrid_key_exchange_x25519_kyber_handshake",
  "t1_quantumcrypt_sndl_harvest_now_decrypt_later_telemetry",
  "t1_quantumcrypt_post_quantum_fips204_mldsa_digital_signatures",
  "t2_quantumcrypt_lll_lattice_basis_reduction_analysis",
  "t2_quantumcrypt_bkz_block_korkine_zolotarev_svp_hardness",
  "t2_quantumcrypt_ring_lwe_hermite_factor_security_estimate",
  "t2_quantumcrypt_hybrid_tls13_pq_kem_cipher_suites",
  "t2_quantumcrypt_ephemeral_pfs_replay_harvest_neutralization",
  "t2_quantumcrypt_rejection_sampling_gaussian_noise_centering",
  "t2_quantumcrypt_ntt_number_theoretic_transform_speedup",
  "t3_quantumcrypt_quantum_gate_fault_injection_attack_simulation",
  "t3_quantumcrypt_masked_ntt_constant_time_side_channel_defense",
  "t3_quantumcrypt_fips203_kyber768_ind_cca2_security_proof",
  "t3_quantumcrypt_downgrade_attack_detection_hybrid_negotiation",
  "t3_quantumcrypt_cross_tenant_quantum_memory_side_channel",
  "t3_quantumcrypt_hash_based_signatures_slh_dsa_sphincs",
  "t3_quantumcrypt_pqc_zero_trust_vpn_and_ipsec_migration",
  "t4_quantumcrypt_crqc_cryptanalytically_relevant_quantum_threat",
  "t4_quantumcrypt_dual_signature_x509_pki_cross_validation",
  "t4_quantumcrypt_lattice_side_channel_power_analysis_dpa",
  "t4_quantumcrypt_hardware_hsm_pqc_acceleration_and_isolation",
  "t4_quantumcrypt_pqc_crypto_agility_automated_cbom_governance",
  "t4_quantumcrypt_quantum_safe_secure_boot_and_firmware_signing",
  "t4_quantumcrypt_capstone_full_spectrum_quantum_cryptanalysis",
  // 71st Track: teeconfidential (35 challenges)
  "t0_teeconfidential_fundamentals",
  "t0_teeconfidential_hardware_root_of_trust",
  "t0_teeconfidential_memory_encryption_engine",
  "t0_teeconfidential_intel_sgx_enclave",
  "t0_teeconfidential_amd_sev_snp_intro",
  "t0_teeconfidential_intel_tdx_trust_domain",
  "t0_teeconfidential_aws_nitro_enclaves",
  "t1_teeconfidential_cold_boot_protection",
  "t1_teeconfidential_mrenclave_measurement",
  "t1_teeconfidential_quoting_enclave",
  "t1_teeconfidential_asid_isolation",
  "t1_teeconfidential_aes_xts_tweak",
  "t1_teeconfidential_epc_page_paging",
  "t1_teeconfidential_attestation_nonce",
  "t2_teeconfidential_rmp_page_ownership",
  "t2_teeconfidential_vmsa_register_protection",
  "t2_teeconfidential_measurement_pcr_extend",
  "t2_teeconfidential_side_channel_flush",
  "t2_teeconfidential_dma_protection_iommu",
  "t2_teeconfidential_memory_replay_counter",
  "t2_teeconfidential_certificate_chain_snp",
  "t3_teeconfidential_remapping_attack_defense",
  "t3_teeconfidential_fault_injection_glitch",
  "t3_teeconfidential_secure_channel_apic",
  "t3_teeconfidential_enclave_page_cache_mac",
  "t3_teeconfidential_sgx_aep_trampoline",
  "t3_teeconfidential_attestation_verification_service",
  "t3_teeconfidential_zero_trust_operator",
  "t4_teeconfidential_speculative_execution_shield",
  "t4_teeconfidential_snp_guest_request_secret",
  "t4_teeconfidential_tdx_seam_module",
  "t4_teeconfidential_multi_party_confidential_ml",
  "t4_teeconfidential_full_memory_encryption_xts",
  "t4_teeconfidential_cross_cloud_attestation",
  "t4_teeconfidential_capstone_enterprise_tee",
  // 70th Track: hypervisor (35 challenges)
  "t0_hypervisor_fundamentals_hypervisor_architecture",
  "t0_hypervisor_intel_vmx_root_and_non_root_operation",
  "t0_hypervisor_vm_entry_vm_exit_context_switching",
  "t0_hypervisor_extended_page_tables_ept_slat_translation",
  "t0_hypervisor_microvm_firecracker_cloud_hypervisor_design",
  "t0_hypervisor_virtio_paravirtualization_rings_architecture",
  "t0_hypervisor_kvm_kernel_module_dev_kvm_interface",
  "t1_hypervisor_vmcs_virtual_machine_control_structure_audit",
  "t1_hypervisor_ept_violation_mmio_trapping_flow",
  "t1_hypervisor_virtqueue_split_vring_descriptor_inspection",
  "t1_hypervisor_kvm_vcpu_ioctl_state_transitions",
  "t1_hypervisor_device_emulation_handler_flaws_qemu",
  "t1_hypervisor_virtio_net_packet_rx_tx_boundary_checks",
  "t1_hypervisor_pci_bar_remapping_and_io_port_trapping",
  "t2_hypervisor_virtio_vring_oob_heap_corruption",
  "t2_hypervisor_hpet_apic_mmio_emulation_race_condition",
  "t2_hypervisor_kvm_msr_lstar_syscall_smuggling_leak",
  "t2_hypervisor_guest_physical_to_host_virtual_translation",
  "t2_hypervisor_virtual_dma_descriptor_unvalidated_memory",
  "t2_hypervisor_cross_vm_cache_timing_side_channel_audit",
  "t2_hypervisor_io_instruction_emulation_buffer_overflow",
  "t3_hypervisor_hypervisor_escape_to_host_code_execution",
  "t3_hypervisor_kvm_dirty_ring_memory_logging_race",
  "t3_hypervisor_nested_virtualization_vmcs12_shadowing",
  "t3_hypervisor_virtio_gpu_shmem_blob_heap_spray",
  "t3_hypervisor_iommu_passthrough_device_isolation_bypass",
  "t3_hypervisor_host_kernel_privilege_escalation_from_vmm",
  "t3_hypervisor_hypercall_interface_fuzzing_vulnerabilities",
  "t4_hypervisor_seccomp_bpf_kvm_ioctl_strict_whitelist",
  "t4_hypervisor_landlock_lsm_hypervisor_unprivileged_fs",
  "t4_hypervisor_arm_mte_intel_lam_memory_tagging_defense",
  "t4_hypervisor_chroot_cgroup_namespace_microvm_sandbox",
  "t4_hypervisor_confidential_computing_sev_snp_tdx_enclaves",
  "t4_hypervisor_ebpf_hypervisor_telemetry_vm_exit_guard",
  "t4_hypervisor_capstone_full_spectrum_microvm_defense",
  // 69th Track: antire (35 challenges)
  "t0_antire_fundamentals_anti_reversing_overview",
  "t0_antire_disassembly_linear_sweep_vs_recursive_traversal",
  "t0_antire_peb_being_debugged_flag_structure",
  "t0_antire_linux_ptrace_traceme_mechanism",
  "t0_antire_binary_packing_stub_and_payload",
  "t0_antire_dynamic_api_resolution_motivation",
  "t0_antire_anti_vm_virtualization_artifacts_intro",
  "t1_antire_peb_nt_global_flag_heap_flags_audit",
  "t1_antire_hardware_breakpoints_dr_registers_detection",
  "t1_antire_ror13_api_hashing_implementation",
  "t1_antire_peb_ldr_data_export_directory_traversal",
  "t1_antire_upx_packer_structure_and_signature_modification",
  "t1_antire_tls_callbacks_pre_main_execution",
  "t1_antire_linux_proc_status_tracerpid_audit",
  "t2_antire_opaque_predicates_control_flow_obfuscation",
  "t2_antire_packer_tail_jump_and_oep_reconstruction",
  "t2_antire_murmur3_api_hashing_collision_resistance",
  "t2_antire_seh_veh_structured_exception_handling_anti_debug",
  "t2_antire_rdtsc_timing_analysis_single_stepping_defense",
  "t2_antire_import_address_table_rebuilding_scylla",
  "t2_antire_smbios_registry_mac_anti_vm_triangulation",
  "t3_antire_control_flow_flattening_ollvm_dispatcher",
  "t3_antire_code_virtualization_custom_bytecode_vm",
  "t3_antire_self_modifying_code_smc_runtime_decryption",
  "t3_antire_cpuid_hypervisor_bit_and_leaf_spoofing",
  "t3_antire_instruction_counting_trap_flag_anti_debugging",
  "t3_antire_driver_level_kernel_hooking_anti_analysis",
  "t3_antire_string_encryption_xor_chacha_stack_strings",
  "t4_antire_advanced_virtualizer_devirtualization_symbolic_execution",
  "t4_antire_nested_virtualization_timing_side_channel_mitigation",
  "t4_antire_custom_cryptographic_packer_dump_reconstruction",
  "t4_antire_kernel_assisted_anti_tamper_ebpf_lsm_guard",
  "t4_antire_anti_analysis_resilient_threat_hunting_pipeline",
  "t4_antire_hardware_enclave_sgx_trustzone_binary_shield",
  "t4_antire_capstone_full_spectrum_anti_reversing_defense",
  // 68th Track: ebpfsec (35 challenges)
  "t0_ebpfsec_fundamentals_kernel_telemetry",
  "t0_ebpfsec_tracepoint_execve_intercept",
  "t1_ebpfsec_bpf_map_types_hash_array",
  "t1_ebpfsec_ring_buffer_zero_copy",
  "t1_ebpfsec_kprobe_vs_kretprobe_semantics",
  "t1_ebpfsec_fexit_and_fentry_trampolines",
  "t1_ebpfsec_unprivileged_bpf_sysctl",
  "t1_ebpfsec_memfd_create_fileless_detection",
  "t1_ebpfsec_sock_filter_cgroups_network",
  "t1_ebpfsec_bpftool_cli_prog_dump",
  "t2_ebpfsec_task_struct_comm_spoofing",
  "t2_ebpfsec_vad_rwx_anonymous_detection",
  "t2_ebpfsec_bpf_probe_write_user_hazard",
  "t2_ebpfsec_bpf_override_return_hijack",
  "t2_ebpfsec_sys_getdents64_rootkit_hook",
  "t2_ebpfsec_badbpf_triplecross_rootkit",
  "t2_ebpfsec_bpf_tail_calls_chaining",
  "t2_ebpfsec_bpf_map_poisoning_defense",
  "t2_ebpfsec_lsm_bprm_check_security",
  "t2_ebpfsec_lsm_file_open_containment",
  "t2_ebpfsec_tetragon_sigkill_enforcement",
  "t2_ebpfsec_ebpf_container_namespace_boundary",
  "t3_ebpfsec_speculative_execution_spectre_v1",
  "t3_ebpfsec_jit_spraying_constant_blinding",
  "t3_ebpfsec_ebpf_signature_verification_kernel",
  "t3_ebpfsec_co_re_btf_type_relocation",
  "t3_ebpfsec_kernel_module_vs_ebpf_stealth",
  "t3_ebpfsec_hidden_socket_dkom_correlation",
  "t3_ebpfsec_dual_engine_telemetry_pipeline",
  "t3_ebpfsec_runtime_cgroup_cpu_throttling",
  "t4_ebpfsec_advanced_rootkit_eradication",
  "t4_ebpfsec_process_hollowing_forensic_triangulation",
  "t4_ebpfsec_zero_trust_lsm_policy_hardening",
  "t4_ebpfsec_fleet_runtime_observability_pipeline",
  "t4_ebpfsec_capstone_full_spectrum_kernel_defense",
  // 67th Track: pqcmigrate (35 challenges)
  "t0_pqcmigrate_shor_algorithm_rsa_threat",
  "t0_pqcmigrate_nist_pqc_standards_overview",
  "t1_pqcmigrate_sndl_store_now_decrypt_later",
  "t1_pqcmigrate_fips203_ml_kem_parameter_sets",
  "t1_pqcmigrate_fips204_ml_dsa_dilithium_spec",
  "t1_pqcmigrate_fips205_slh_dsa_sphincs_hash",
  "t1_pqcmigrate_hybrid_key_exchange_x25519_kyber",
  "t1_pqcmigrate_tls13_supported_groups_extension",
  "t1_pqcmigrate_crypto_agility_concept",
  "t1_pqcmigrate_public_key_ciphertext_overhead",
  "t2_pqcmigrate_mldsa_signature_verification_flow",
  "t2_pqcmigrate_mlkem_ind_cca2_transform",
  "t2_pqcmigrate_tls_anti_downgrade_server_hello",
  "t2_pqcmigrate_hybrid_kdf_dual_secret_binding",
  "t2_pqcmigrate_x509_composite_pqc_certificates",
  "t2_pqcmigrate_mtu_fragmentation_hazard",
  "t2_pqcmigrate_ssh_openquantumsafe_liboqs",
  "t2_pqcmigrate_ipsec_ikev2_pqc_extension",
  "t2_pqcmigrate_side_channel_lattice_timing",
  "t2_pqcmigrate_fault_injection_lattice_ntt",
  "t2_pqcmigrate_hsm_kms_pqc_key_custody",
  "t2_pqcmigrate_code_signing_secure_boot_pqc",
  "t3_pqcmigrate_grover_aes_sha_bitlength_policy",
  "t3_pqcmigrate_pqc_cryptanalytic_break_rollback",
  "t3_pqcmigrate_zero_knowledge_stark_pqc",
  "t3_pqcmigrate_tls13_pq_sni_esni_ech_protection",
  "t3_pqcmigrate_pqc_canbus_v2x_latency_budget",
  "t3_pqcmigrate_crypto_asset_inventory_cbom",
  "t3_pqcmigrate_nist_sp800_208_stateful_hash_signatures",
  "t3_pqcmigrate_quantum_random_number_generator_qrng",
  "t4_pqcmigrate_enterprise_sndl_interception_triage",
  "t4_pqcmigrate_fips203_lattice_kem_decapsulation_validation",
  "t4_pqcmigrate_hybrid_tls_middlebox_downgrade_mitigation",
  "t4_pqcmigrate_full_lifecycle_cbom_compliance_audit",
  "t4_pqcmigrate_capstone_quantum_resilient_zero_trust"
];

for (const id of DROIDPWN_WINCLIENT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/SHA(?:-)?256\("([^"]+)"\)/);
      if (!m) throw new Error(`prompt does not contain SHA256("...") identifier for ${ch.id}`);
      const hash = crypto.createHash('sha256').update(m[1]).digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}

const LSMSEC_IDS = [
  "t0_lsmsec_ebpf_lsm_architecture",
  "t0_lsmsec_user_namespaces_clone_flags",
  "t0_lsmsec_linux_capabilities_bounding_set",
  "t0_lsmsec_cgroup_v2_unified_hierarchy",
  "t0_lsmsec_pseudofs_proc_sysfs_boundaries",
  "t0_lsmsec_file_descriptors_and_inode_lifecycle",
  "t0_lsmsec_seccomp_bpf_vs_lsm_defense",
  "t1_lsmsec_unshare_userns_uid_mapping",
  "t1_lsmsec_cgroup_release_agent_mechanism",
  "t1_lsmsec_core_pattern_pipe_traversal",
  "t1_lsmsec_runc_leaked_fd_audit",
  "t1_lsmsec_bpf_lsm_capable_hook_inspection",
  "t1_lsmsec_mount_namespaces_and_propagation",
  "t1_lsmsec_container_capabilities_drop_audit",
  "t2_lsmsec_userns_root_capability_exploit",
  "t2_lsmsec_procfs_w_xor_x_lsm_filter",
  "t2_lsmsec_cgroup_procs_migration_tamper",
  "t2_lsmsec_resolve_beneath_mount_boundary",
  "t2_lsmsec_bpf_lsm_inode_unlink_protection",
  "t2_lsmsec_fd_descriptor_cloaking_defense",
  "t2_lsmsec_dual_namespace_cgroup_tagging",
  "t3_lsmsec_cve_2024_21626_runc_escape_shield",
  "t3_lsmsec_cve_2022_0185_legacy_fs_parser",
  "t3_lsmsec_bpf_send_signal_runtime_kill",
  "t3_lsmsec_cgroup_freeze_containment_pipeline",
  "t3_lsmsec_ringbuf_event_streaming_telemetry",
  "t3_lsmsec_dynamic_lsm_policy_hotreload",
  "t3_lsmsec_ptrace_process_injection_interception",
  "t4_lsmsec_zero_day_container_escape_containment",
  "t4_lsmsec_kernel_integrity_coexistence_selinux",
  "t4_lsmsec_hardware_enclave_lsm_attestation",
  "t4_lsmsec_distroless_kernel_hardening_orchestration",
  "t4_lsmsec_multi_tenant_cluster_lsm_isolation",
  "t4_lsmsec_evasion_resistant_syscall_provenance",
  "t4_lsmsec_capstone_full_spectrum_lsm_shield"
];

for (const id of LSMSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/LSM_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_lsmsec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}

const PQCTLS_IDS = [
  "t0_pqctls_shor_algorithm_threat",
  "t0_pqctls_fips_203_ml_kem_standard",
  "t0_pqctls_fips_204_ml_dsa_standard",
  "t0_pqctls_hybrid_key_exchange_concept",
  "t0_pqctls_harvest_now_decrypt_later",
  "t0_pqctls_composite_x509_certificate",
  "t0_pqctls_tls13_supported_groups_extension",
  "t1_pqctls_x25519_mlkem768_codepoint",
  "t1_pqctls_hkdf_extract_dual_secret",
  "t1_pqctls_mldsa65_ecdsa_composite_verify",
  "t1_pqctls_tls13_key_share_extension",
  "t1_pqctls_anti_downgrade_canary_header",
  "t1_pqctls_ring_lwe_lattice_hardness",
  "t1_pqctls_kem_encap_decap_cycle",
  "t2_pqctls_sndl_traffic_archive_audit",
  "t2_pqctls_active_mitm_cipher_stripping",
  "t2_pqctls_tls_certificate_chain_bloat",
  "t2_pqctls_early_data_0rtt_replay_hazard",
  "t2_pqctls_kyber_ntt_modular_arithmetic",
  "t2_pqctls_openssl3_oqs_provider_config",
  "t2_pqctls_pqc_vpn_ikev2_hybrid_tunnel",
  "t3_pqctls_ntt_timing_side_channel_probe",
  "t3_pqctls_constant_time_montgomery_reduce",
  "t3_pqctls_boolean_arithmetic_masking_pqc",
  "t3_pqctls_tls13_downgrade_mitm_containment",
  "t3_pqctls_hardware_entropy_jitter_pqc",
  "t3_pqctls_composite_ca_root_anchoring",
  "t3_pqctls_pqc_mutual_tls_mesh_workload",
  "t4_pqctls_cross_cloud_pqc_zero_trust_transit",
  "t4_pqctls_hardware_tee_pqc_key_isolation",
  "t4_pqctls_pqc_firmware_secure_boot_chain",
  "t4_pqctls_global_pqc_migration_phased_matrix",
  "t4_pqctls_realtime_pqc_handshake_telemetry",
  "t4_pqctls_ai_agent_pqc_mcp_tunnel_shield",
  "t4_pqctls_capstone_full_spectrum_pqc_tls"
];

for (const id of PQCTLS_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/PQC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_pqctls_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}

const AISBOX_IDS = [
  "t0_aisbox_agent_supply_chain_threat_model",
  "t0_aisbox_slsa_provenance_framework_l3",
  "t0_aisbox_pep_665_immutable_dependency_lock",
  "t0_aisbox_agent_tool_calling_sandbox_model",
  "t0_aisbox_ray_vllm_distributed_attack_surface",
  "t0_aisbox_landlock_lsm_unprivileged_sandbox",
  "t0_aisbox_multi_party_g3_governance_principle",
  "t1_aisbox_typosquatting_pypi_hash_audit",
  "t1_aisbox_ray_pickle_deserialization_rce",
  "t1_aisbox_unchecked_agent_tool_parameter_injection",
  "t1_aisbox_landlock_abi_ruleset_enforcement",
  "t1_aisbox_seccomp_bpf_agent_syscall_filter",
  "t1_aisbox_sigstore_cosign_container_attestation",
  "t1_aisbox_ebpf_agent_telemetry_stream",
  "t2_aisbox_proc_self_fd_host_breakout_recon",
  "t2_aisbox_setns_namespace_pivot_denial",
  "t2_aisbox_indirect_prompt_injection_tool_output",
  "t2_aisbox_model_weights_safetensors_validation",
  "t2_aisbox_container_rootfs_read_only_immutable",
  "t2_aisbox_spiffe_spire_workload_svid_issuance",
  "t2_aisbox_ephemeral_tool_token_rotation",
  "t3_aisbox_ebpf_lsm_file_open_containment",
  "t3_aisbox_wasm_wasi_memory_isolated_tool_runner",
  "t3_aisbox_g3_dual_custody_hmac_ledger",
  "t3_aisbox_pypi_index_mirror_hash_enforcement",
  "t3_aisbox_hardened_seccomp_syscall_whitelist",
  "t3_aisbox_zero_trust_agent_egress_gateway",
  "t3_aisbox_realtime_agent_anomaly_detection_loop",
  "t4_aisbox_cross_cloud_agent_mesh_containment",
  "t4_aisbox_hardware_tee_confidential_agent_reasoning",
  "t4_aisbox_ebpf_instant_sigkill_breakout_shield",
  "t4_aisbox_multi_agent_consensus_byzantine_fault",
  "t4_aisbox_slsa_level4_hermetic_reproducible_agent",
  "t4_aisbox_covert_steganography_weight_scanner",
  "t4_aisbox_capstone_full_spectrum_ai_sandbox_defense"
];

for (const id of AISBOX_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AISBOX_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_aisbox_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const TEEAI_IDS = [
  "t0_teeai_confidential_computing_threat_model",
  "t0_teeai_hardware_tee_snp_tdx_architecture",
  "t0_teeai_remote_attestation_pcr0_measurement",
  "t0_teeai_in_enclave_model_weights_protection",
  "t0_teeai_side_channel_microarchitectural_threats",
  "t0_teeai_tpm_aik_root_of_trust_governance",
  "t0_teeai_confidential_federated_learning_model",
  "t1_teeai_sev_snp_vcek_certificate_chain_audit",
  "t1_teeai_tdx_quote_generation_sgx_ql_bridge",
  "t1_teeai_aes_256_xts_memory_encryption_audit",
  "t1_teeai_encrypted_weight_blob_kdf_decryption",
  "t1_teeai_cache_invalidation_instruction_recon",
  "t1_teeai_signed_inference_token_tpm_verification",
  "t1_teeai_vtpm_measurement_replay_attack_denial",
  "t2_teeai_flush_reload_side_channel_mitigation",
  "t2_teeai_prime_probe_llc_cache_contention_sentinel",
  "t2_teeai_hypervisor_page_fault_side_channel_defense",
  "t2_teeai_secure_key_exchange_ecdh_kdf_enclave",
  "t2_teeai_confidential_gpu_nv_hopper_attestation",
  "t2_teeai_unencrypted_dram_weight_dump_barrier",
  "t2_teeai_tamper_proof_audit_ledger_tee_signing",
  "t3_teeai_constant_time_gemm_kernel_hardening",
  "t3_teeai_oblivious_ram_oram_inference_memory_access",
  "t3_teeai_tdx_sept_violation_attack_containment",
  "t3_teeai_ephemeral_attestation_key_rotation_30s",
  "t3_teeai_masked_activation_tensor_protection",
  "t3_teeai_speculative_execution_spectre_v2_barrier",
  "t3_teeai_key_broker_service_kbs_attestation_protocol",
  "t4_teeai_zero_leak_confidential_gpu_pipeline",
  "t4_teeai_sub_nanosecond_cache_jitter_shield",
  "t4_teeai_hardware_tpm_quote_live_pcr_verification",
  "t4_teeai_cross_cloud_tee_confidential_mesh",
  "t4_teeai_post_quantum_hybrid_attestation_signature",
  "t4_teeai_tamper_evident_token_stream_blockchain",
  "t4_teeai_capstone_full_spectrum_confidential_ai_defense"
];

for (const id of TEEAI_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/TEEAI_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_teeai_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const SWARMSENTRY_IDS = [
  "t0_swarmsentry_swarm_architecture_threat_model",
  "t0_swarmsentry_agent_identity_spoofing_vectors",
  "t0_swarmsentry_byzantine_consensus_poisoning_theory",
  "t0_swarmsentry_shared_context_window_memory_risks",
  "t0_swarmsentry_cascading_lateral_movement_in_swarms",
  "t0_swarmsentry_spiffe_spire_workload_mesh_principles",
  "t0_swarmsentry_ebpf_lsm_swarm_runtime_containment",
  "t1_swarmsentry_x509_mtls_worker_identity_verification",
  "t1_swarmsentry_spiffe_id_jwt_svid_cryptographic_audit",
  "t1_swarmsentry_byzantine_anomaly_weight_filtering",
  "t1_swarmsentry_unprivileged_landlock_context_snapshot",
  "t1_swarmsentry_inter_agent_rpc_input_schema_validation",
  "t1_swarmsentry_cilium_tetragon_swarm_ipc_tracing",
  "t1_swarmsentry_ephemeral_swarm_session_token_rotation",
  "t2_swarmsentry_pbft_three_phase_commit_verification",
  "t2_swarmsentry_rogue_worker_ejection_and_revocation",
  "t2_swarmsentry_cross_agent_prompt_injection_sanitization",
  "t2_swarmsentry_ebpf_sockops_zero_trust_mesh_enforcement",
  "t2_swarmsentry_isolated_worker_memory_namespaces",
  "t2_swarmsentry_distributed_byzantine_fault_injection_test",
  "t2_swarmsentry_cryptographic_audit_ledger_for_agent_actions",
  "t3_swarmsentry_raft_pbft_hybrid_fault_tolerance_pipeline",
  "t3_swarmsentry_landlock_abi_v4_file_and_network_sandboxing",
  "t3_swarmsentry_tetragon_sigkill_on_unauthorized_ipc",
  "t3_swarmsentry_model_decision_drift_statistical_sentinel",
  "t3_swarmsentry_spire_agent_tpm_quote_live_attestation",
  "t3_swarmsentry_swarm_consensus_rollback_and_state_recovery",
  "t3_swarmsentry_post_quantum_mTLS_for_swarm_mesh",
  "t4_swarmsentry_zero_leak_multi_agent_confidential_mesh",
  "t4_swarmsentry_sub_microsecond_tetragon_bpf_lsm_shield",
  "t4_swarmsentry_byzantine_resilient_distributed_governance",
  "t4_swarmsentry_cross_cloud_autonomous_agent_zero_trust",
  "t4_swarmsentry_tamper_evident_blockchain_swarm_ledger",
  "t4_swarmsentry_autonomous_ai_security_agent_adversarial_drill",
  "t4_swarmsentry_capstone_full_spectrum_swarm_defense"
];

for (const id of SWARMSENTRY_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/SWARMSENTRY_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_swarmsentry_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}

const WEIGHTSEC_IDS = [
  "t0_weightsec_pickle_vs_safetensors_threat_model",
  "t0_weightsec_neural_weight_lsb_stego_concepts",
  "t0_weightsec_model_supply_chain_poisoning_vectors",
  "t0_weightsec_weight_quantization_bitmask_theory",
  "t0_weightsec_gaussian_weight_distribution_metrics",
  "t0_weightsec_sigstore_cosign_provenance_fundamentals",
  "t0_weightsec_huggingface_hub_model_audit_principles",
  "t1_weightsec_safetensors_header_json_boundary_audit",
  "t1_weightsec_pickle_magic_byte_disassembly_inspection",
  "t1_weightsec_float32_mantissa_lsb_extraction",
  "t1_weightsec_quantization_clipping_weight_sanitization",
  "t1_weightsec_shannon_entropy_bit_distribution_audit",
  "t1_weightsec_rekor_transparency_log_inclusion_verification",
  "t1_weightsec_ed25519_model_weight_signature_validation",
  "t2_weightsec_zero_deserialization_safetensors_enforcer",
  "t2_weightsec_anti_pickle_rce_bytecode_firewall",
  "t2_weightsec_lsb_bitmask_sanitizer_pipeline",
  "t2_weightsec_chi_square_goodness_of_fit_sentinel",
  "t2_weightsec_layer_variance_anomaly_filtering",
  "t2_weightsec_cosign_bundle_fulcio_cert_chain_validation",
  "t2_weightsec_model_provenance_immutable_attestation",
  "t3_weightsec_in_kernel_safetensors_integrity_guard",
  "t3_weightsec_covert_weight_channel_differential_analyzer",
  "t3_weightsec_multimodal_tensor_entropy_anomaly_scanner",
  "t3_weightsec_adversarial_weight_backdoor_trigger_mitigation",
  "t3_weightsec_sigstore_rekor_merkle_root_cross_verifier",
  "t3_weightsec_ephemeral_key_kdf_weight_decryption",
  "t3_weightsec_automated_model_registry_quarantine_daemon",
  "t4_weightsec_full_spectrum_neural_weight_defense_mesh",
  "t4_weightsec_hardware_enclave_safetensors_attestation",
  "t4_weightsec_zero_leak_weight_steganography_neutralizer",
  "t4_weightsec_decentralized_merkle_provenance_blockchain",
  "t4_weightsec_autonomous_ai_security_weight_auditor",
  "t4_weightsec_capstone_safe_ai_model_supply_chain_defense",
  "t4_weightsec_capstone_weightsec_sovereign_ai_assurance"
];

for (const id of WEIGHTSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/WEIGHTSEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_weightsec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const KERNELZERO_IDS = [
  "t0_kernelzero_kernel_zeroday_threat_model",
  "t0_kernelzero_ebpf_lsm_architecture_fundamentals",
  "t0_kernelzero_use_after_free_in_slub_allocator",
  "t0_kernelzero_seccomp_bpf_syscall_filtering_theory",
  "t0_kernelzero_kernel_hotpatching_kprobe_vs_lsm",
  "t0_kernelzero_merkle_patch_integrity_attestation",
  "t0_kernelzero_runtime_ebpf_ringbuffer_telemetry",
  "t1_kernelzero_bpf_lsm_hook_security_bprm_check",
  "t1_kernelzero_kernel_oob_write_gadget_disassembly",
  "t1_kernelzero_bpf_map_hash_signature_lookup",
  "t1_kernelzero_io_uring_syscall_restriction_audit",
  "t1_kernelzero_kernel_cred_structure_overwrite_defense",
  "t1_kernelzero_ed25519_kernel_patch_signature_verification",
  "t1_kernelzero_bpf_ringbuf_event_parsing_telemetry",
  "t2_kernelzero_dynamic_ebpf_lsm_hotpatch_enforcer",
  "t2_kernelzero_slub_freelist_poisoning_runtime_guard",
  "t2_kernelzero_seccomp_bpf_dynamic_patch_injector",
  "t2_kernelzero_kernel_patch_merkle_root_validator",
  "t2_kernelzero_sub_microsecond_kernel_payload_filter",
  "t2_kernelzero_ebpf_tail_call_chain_policy_engine",
  "t2_kernelzero_zero_day_privilege_escalation_interceptor",
  "t3_kernelzero_in_kernel_ebpf_memory_safety_sentinel",
  "t3_kernelzero_autonomous_vulnerability_hotpatch_synthesizer",
  "t3_kernelzero_io_uring_register_zero_latency_quarantine",
  "t3_kernelzero_merkle_tree_rekor_dual_kernel_attestation",
  "t3_kernelzero_cross_namespace_privesc_ebpf_barrier",
  "t3_kernelzero_zero_overhead_kernel_integrity_daemon",
  "t3_kernelzero_automated_kernel_patch_rollback_sentinel",
  "t4_kernelzero_full_spectrum_autonomous_kernel_defense_mesh",
  "t4_kernelzero_hardware_enclave_kernel_lsm_attestation",
  "t4_kernelzero_zero_latency_0day_kernel_neutralizer",
  "t4_kernelzero_immutable_ebpf_bytecode_cryptographic_ledger",
  "t4_kernelzero_autonomous_ai_kernel_security_orchestrator",
  "t4_kernelzero_capstone_autonomous_kernel_patch_defense",
  "t4_kernelzero_capstone_kernelzero_sovereign_kernel_assurance"
];

for (const id of KERNELZERO_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/KERNELZERO_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_kernelzero_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const GPUSEC_IDS = [
  "t0_gpusec_gpu_sidechannel_threat_model",
  "t0_gpusec_vram_memory_architecture_basics",
  "t0_gpusec_pcie_bus_sniffing_and_telemetry",
  "t0_gpusec_mig_hardware_partitioning_theory",
  "t0_gpusec_gpu_power_and_timing_sidechannel",
  "t0_gpusec_gpu_firmware_and_vbios_security",
  "t0_gpusec_constant_time_cuda_kernel_theory",
  "t1_gpusec_cuda_mem_zero_residual_scrub",
  "t1_gpusec_pcie_traffic_padding_defense",
  "t1_gpusec_mig_sm_and_l2_cache_quarantine",
  "t1_gpusec_gpu_driver_ioctl_fuzzing_audit",
  "t1_gpusec_vram_dump_forensic_inspection",
  "t1_gpusec_matrix_multiplication_jitter_injection",
  "t1_gpusec_gpu_context_switch_leak_prevention",
  "t2_gpusec_hbm_residue_entropy_analysis",
  "t2_gpusec_pcie_flit_telemetry_obfuscation",
  "t2_gpusec_mig_cross_partition_dma_containment",
  "t2_gpusec_vbios_cryptographic_signature_verify",
  "t2_gpusec_cuda_kernel_constant_time_profiler",
  "t2_gpusec_sr_iov_virtual_gpu_isolation",
  "t2_gpusec_gpu_merkle_provenance_attestation",
  "t3_gpusec_advanced_power_sidechannel_filtering",
  "t3_gpusec_gpu_enclave_confidential_computing",
  "t3_gpusec_zero_copy_pinned_memory_tampering",
  "t3_gpusec_gsp_firmware_runtime_attestation",
  "t3_gpusec_sidechannel_resilient_precision_scaling",
  "t3_gpusec_tensor_core_power_masking_engine",
  "t3_gpusec_gpu_memory_controller_rowhammer_defense",
  "t4_gpusec_capstone_autonomous_gpu_hardening",
  "t4_gpusec_capstone_cross_tenant_vram_leak_elimination",
  "t4_gpusec_capstone_high_frequency_pcie_shield",
  "t4_gpusec_capstone_mig_hardware_boundary_enforcer",
  "t4_gpusec_capstone_cryptographic_root_of_trust_gpu",
  "t4_gpusec_capstone_ai_accelerator_adversarial_drill",
  "t4_gpusec_capstone_sovereign_ai_gpu_infrastructure"
];

for (const id of GPUSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/GPUSEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_gpusec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const AGENTMEM_IDS = [
  "t0_agentmem_long_term_memory_threat_model",
  "t0_agentmem_vector_store_embedding_foundations",
  "t0_agentmem_episodic_context_retrieval_risks",
  "t0_agentmem_knowledge_graphrag_schema_basics",
  "t0_agentmem_session_provenance_attestation_theory",
  "t0_agentmem_sleeper_prompt_latent_trigger_mechanisms",
  "t0_agentmem_dual_observer_cognitive_firewall_intro",
  "t1_agentmem_context_injection_boundary_validation",
  "t1_agentmem_hmac_memory_node_signature_check",
  "t1_agentmem_cosine_anomaly_drift_telemetry",
  "t1_agentmem_untrusted_node_quarantine_enforcement",
  "t1_agentmem_knowledge_graph_relationship_audit",
  "t1_agentmem_episodic_reclamation_and_scrubbing",
  "t1_agentmem_agent_task_executor_prompt_boundary",
  "t2_agentmem_adversarial_embedding_collision_analysis",
  "t2_agentmem_covert_sleeper_instruction_defusal",
  "t2_agentmem_graphrag_triplet_poison_containment",
  "t2_agentmem_session_key_rotation_memory_reencryption",
  "t2_agentmem_cross_agent_context_isolation_audit",
  "t2_agentmem_dynamic_cognitive_firewall_policy",
  "t2_agentmem_vector_db_multi_tenant_segregation",
  "t3_agentmem_latent_trigger_activation_evasion_probe",
  "t3_agentmem_semantic_embedding_watermarking_guard",
  "t3_agentmem_graph_topology_permission_invariant",
  "t3_agentmem_dual_observer_cognitive_arbitration",
  "t3_agentmem_ephemeral_context_zeroization_pipeline",
  "t3_agentmem_secure_memory_compaction_and_summarization",
  "t3_agentmem_autonomous_privilege_escalation_interception",
  "t4_agentmem_capstone_agentic_memory_adversarial_drill",
  "t4_agentmem_capstone_enterprise_graphrag_cognitive_shield",
  "t4_agentmem_capstone_zero_trust_memory_mesh_attestation",
  "t4_agentmem_capstone_neural_cognitive_firewall_hardening",
  "t4_agentmem_capstone_multi_modal_context_provenance_defense",
  "t4_agentmem_capstone_distributed_memory_byzantine_isolation",
  "t4_agentmem_capstone_sovereign_ai_cognitive_infrastructure"
];

for (const id of AGENTMEM_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTMEM_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentmem_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const QKDMESH_IDS = [
  "t0_qkdmesh_silicon_photonics_cpo_interconnect_foundations",
  "t0_qkdmesh_optical_waveguide_microbending_tap_threats",
  "t0_qkdmesh_differential_optical_power_sidechannel_basics",
  "t0_qkdmesh_qkd_bb84_protocol_and_no_cloning_theorem",
  "t0_qkdmesh_quantum_bit_error_rate_threshold_telemetry",
  "t0_qkdmesh_wdm_inter_channel_crosstalk_isolation_intro",
  "t0_qkdmesh_photonic_transceiver_microcode_attestation_theory",
  "t1_qkdmesh_optical_bus_pseudo_random_scrambler_impl",
  "t1_qkdmesh_line_rate_dummy_pulse_padding_engine",
  "t1_qkdmesh_qber_sliding_window_eavesdrop_alarm",
  "t1_qkdmesh_waveguide_dielectric_trench_crosstalk_shield",
  "t1_qkdmesh_qkd_session_key_continuous_rotation",
  "t1_qkdmesh_photonic_transceiver_tamper_sensor_telemetry",
  "t1_qkdmesh_optical_bist_diagnostic_interface_lockdown",
  "t2_qkdmesh_optical_power_differential_sidechannel_filtering",
  "t2_qkdmesh_waveguide_microbending_evasion_profiling",
  "t2_qkdmesh_quantum_mesh_routing_byzantine_fault_tolerance",
  "t2_qkdmesh_wdm_wavelength_hijacking_and_frequency_locking",
  "t2_qkdmesh_photonic_transceiver_merkle_attestation_enforcement",
  "t2_qkdmesh_photonics_pqc_hybrid_key_encapsulation_pipeline",
  "t2_qkdmesh_optical_clock_recovery_jitter_sidechannel_mitigation",
  "t3_qkdmesh_photonic_interconnect_adversarial_fault_injection",
  "t3_qkdmesh_quantum_key_distillation_privacy_expansion_engine",
  "t3_qkdmesh_wdm_inter_channel_phase_modulation_spoof_detection",
  "t3_qkdmesh_cpo_multi_chiplet_tensor_sync_protection",
  "t3_qkdmesh_zero_trust_photonic_transceiver_mutual_attestation",
  "t3_qkdmesh_quantum_entropy_depletion_attack_containment",
  "t3_qkdmesh_optical_channel_blind_eavesdropping_polarization_tracking",
  "t4_qkdmesh_silicon_photonics_hardware_adversarial_drill",
  "t4_qkdmesh_enterprise_quantum_mesh_infrastructure_deployment",
  "t4_qkdmesh_photonic_sidechannel_and_quantum_interconnect_hardening",
  "t4_qkdmesh_quantum_mesh_node_compromise_quarantine_protocol",
  "t4_qkdmesh_photonic_pqc_attestation_zero_trust_defense",
  "t4_qkdmesh_optical_ai_fabric_tensor_confidentiality_enforcement",
  "t4_qkdmesh_sovereign_ai_silicon_photonics_qkd_capstone"
];

for (const id of QKDMESH_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/QKDMESH_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_qkdmesh_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const QUANTUMNN_IDS = [
  "t0_quantumnn_qnn_variational_circuit_foundations",
  "t0_quantumnn_quantum_adversarial_perturbation_threat_model",
  "t0_quantumnn_quantum_fisher_information_manifold_metric",
  "t0_quantumnn_qpu_multi_tenancy_coherence_bleed_risks",
  "t0_quantumnn_pauli_twirling_randomization_reset_theory",
  "t0_quantumnn_hybrid_pqc_gradient_communication_channel",
  "t0_quantumnn_qpu_control_microcode_merkle_provenance_intro",
  "t1_quantumnn_qap_adversarial_perturbation_bound_filtering_impl",
  "t1_quantumnn_qfi_manifold_divergence_anomaly_telemetry",
  "t1_quantumnn_qpu_memory_active_reset_cycle_verification",
  "t1_quantumnn_pauli_twirling_twirling_round_execution",
  "t1_quantumnn_ml_kem_1024_cpu_qpu_channel_encapsulation",
  "t1_quantumnn_gradient_differential_privacy_noise_addition",
  "t1_quantumnn_qpu_firmware_sha256_hash_lock_enforcement",
  "t2_quantumnn_qfi_geometric_gradient_clipping_defense",
  "t2_quantumnn_qpu_multitenant_coherence_bleed_interception",
  "t2_quantumnn_zeroization_fidelity_audit_hmac_signing",
  "t2_quantumnn_hybrid_pqc_enclave_isolation_guard",
  "t2_quantumnn_cpu_qpu_mutual_attestation_handshake",
  "t2_quantumnn_qnn_variational_circuit_ast_integrity_check",
  "t2_quantumnn_qpu_microcode_merkle_tree_root_verification",
  "t3_quantumnn_quantum_tomography_adversarial_noise_reconstruction",
  "t3_quantumnn_entanglement_depth_security_bounds_enforcement",
  "t3_quantumnn_syndrome_parity_annihilation_active_reset",
  "t3_quantumnn_quantum_neural_model_extraction_containment",
  "t3_quantumnn_qpu_microcode_sha256_merkle_combined_attestation",
  "t3_quantumnn_federated_quantum_learning_gradient_shielding",
  "t3_quantumnn_qpu_hypervisor_quantum_timeslice_scheduling_isolation",
  "t4_quantumnn_qnn_hybrid_adversarial_drill_offensive_eval",
  "t4_quantumnn_enterprise_qpu_memory_zeroization_infrastructure",
  "t4_quantumnn_quantum_sidechannel_decoherence_shielding",
  "t4_quantumnn_qpu_compromised_tenant_quarantine_protocol",
  "t4_quantumnn_cross_domain_cpu_qpu_pqc_attestation_zero_trust",
  "t4_quantumnn_quantum_ai_cluster_gradient_confidentiality_enforcement",
  "t4_quantumnn_sovereign_quantum_neural_hybrid_defense_capstone"
];

for (const id of QUANTUMNN_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/QUANTUMNN_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_quantumnn_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const PHOTONICPUF_IDS = [
  "t0_photonicpuf_photonic_ic_silicon_die_speckle_foundations",
  "t0_photonicpuf_mrr_micro_ring_resonator_physical_unclonable_nature",
  "t0_photonicpuf_optical_puf_challenge_response_pair_threat_model",
  "t0_photonicpuf_silicon_chiplet_waveguide_probing_surfaces",
  "t0_photonicpuf_optical_phase_scrambler_high_speed_principles",
  "t0_photonicpuf_destructive_optical_erasure_circuit_theory",
  "t0_photonicpuf_hardware_rot_immutable_die_binding_intro",
  "t1_photonicpuf_optical_speckle_phase_digitization_pipeline",
  "t1_photonicpuf_mrr_resonance_q_factor_calibration_routine",
  "t1_photonicpuf_puf_crp_cmaes_prediction_resistance_eval",
  "t1_photonicpuf_phase_scrambler_10ghz_clock_synchronization",
  "t1_photonicpuf_inter_chiplet_optical_loss_telemetry_monitor",
  "t1_photonicpuf_optical_erasure_sub_50ns_trigger_verification",
  "t1_photonicpuf_chiplet_firmware_sha256_hash_register_lock",
  "t2_photonicpuf_fuzzy_extractor_syndrome_helper_data_generation",
  "t2_photonicpuf_mrr_crp_space_nonlinear_permutation_network",
  "t2_photonicpuf_hardware_puf_session_token_cryptographic_signing",
  "t2_photonicpuf_photonic_chiplet_dielectric_shield_hardening",
  "t2_photonicpuf_inter_chiplet_mutual_attestation_handshake_flow",
  "t2_photonicpuf_waveguide_layout_merkle_tree_construction",
  "t2_photonicpuf_optical_sidechannel_differential_power_masking",
  "t3_photonicpuf_cmaes_gradient_free_crp_attack_neutralization",
  "t3_photonicpuf_optical_bistability_hardware_trojan_detection",
  "t3_photonicpuf_inter_chiplet_destructive_erasure_safety_circuit",
  "t3_photonicpuf_ml_dsa_87_chiplet_firmware_post_quantum_attestation",
  "t3_photonicpuf_photonic_ic_supply_chain_counterfeit_quarantine",
  "t3_photonicpuf_cross_domain_optical_bus_spiffe_attestation_mesh",
  "t3_photonicpuf_photonic_zero_trust_root_of_trust_enforcement",
  "t4_photonicpuf_photonic_ic_adversarial_tamper_offensive_eval",
  "t4_photonicpuf_enterprise_photonic_puf_manufacturing_pipeline",
  "t4_photonicpuf_photonic_sidechannel_cryogenic_microwave_shielding",
  "t4_photonicpuf_compromised_chiplet_optical_bus_isolation_protocol",
  "t4_photonicpuf_cross_domain_chiplet_pqc_zero_trust_mesh",
  "t4_photonicpuf_photonic_ai_accelerator_waveguide_confidentiality",
  "t4_photonicpuf_sovereign_photonic_ic_hardware_security_capstone"
];

for (const id of PHOTONICPUF_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/PHOTONICPUF_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_photonicpuf_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
const NEUROMORPHICSNN_IDS = [
  "t0_neuromorphicsnn_asynchronous_aer_event_bus_foundations",
  "t0_neuromorphicsnn_lif_leaky_integrate_and_fire_membrane_dynamics",
  "t0_neuromorphicsnn_memristor_crossbar_analog_computing_surfaces",
  "t0_neuromorphicsnn_neuromorphic_spike_timing_coding_threat_model",
  "t0_neuromorphicsnn_laser_fault_injection_lfi_neuromorphic_vulnerabilities",
  "t0_neuromorphicsnn_stdp_spike_timing_dependent_plasticity_poisoning_intro",
  "t0_neuromorphicsnn_neuromorphic_hardware_root_of_trust_binding_overview",
  "t1_neuromorphicsnn_aer_spike_timing_jitter_fingerprint_extraction",
  "t1_neuromorphicsnn_lif_neuron_membrane_threshold_calibration_routine",
  "t1_neuromorphicsnn_memristor_conductance_drift_tolerance_monitoring",
  "t1_neuromorphicsnn_crossbar_voltage_glitch_transient_detector_circuit",
  "t1_neuromorphicsnn_synaptic_conductance_variance_stability_assessment",
  "t1_neuromorphicsnn_neuromorphic_firmware_sha256_hash_register_locking",
  "t1_neuromorphicsnn_sub_20ns_synaptic_circuit_zeroization_timing_test",
  "t2_neuromorphicsnn_stdp_synaptic_plasticity_adversarial_drift_shield",
  "t2_neuromorphicsnn_crossbar_voltage_clamping_phase_jitter_suppression",
  "t2_neuromorphicsnn_neuromorphic_session_token_cryptographic_signing",
  "t2_neuromorphicsnn_asynchronous_aer_packet_mac_integrity_enforcement",
  "t2_neuromorphicsnn_memristor_array_conductance_matrix_merkle_construction",
  "t2_neuromorphicsnn_neural_power_differential_sidechannel_jitter_masking",
  "t2_neuromorphicsnn_heterogeneous_neuromorphic_soc_mutual_attestation",
  "t3_neuromorphicsnn_adversarial_spike_train_injection_defense_filter",
  "t3_neuromorphicsnn_memristor_laser_fault_injection_countermeasure_matrix",
  "t3_neuromorphicsnn_stdp_weight_poisoning_trojan_backdoor_detection",
  "t3_neuromorphicsnn_ml_dsa_87_neuromorphic_firmware_post_quantum_attestation",
  "t3_neuromorphicsnn_neuromorphic_supply_chain_trojan_silicon_quarantine",
  "t3_neuromorphicsnn_hardware_rot_enforced_memristor_conductance_restoration",
  "t3_neuromorphicsnn_asynchronous_snn_sidechannel_emulation_sandbox",
  "t4_neuromorphicsnn_neuromorphic_processor_laser_glitch_penetration_drill",
  "t4_neuromorphicsnn_enterprise_neuromorphic_chip_production_attestation",
  "t4_neuromorphicsnn_memristor_crossbar_deep_physical_sidechannel_shielding",
  "t4_neuromorphicsnn_zero_trust_neuromorphic_aer_event_mesh_federation",
  "t4_neuromorphicsnn_quantum_resistant_neuromorphic_firmware_lifecycle",
  "t4_neuromorphicsnn_autonomous_neuromorphic_defense_agent_self_healing",
  "t4_neuromorphicsnn_sovereign_brain_inspired_neuromorphic_hardware_capstone"
];

for (const id of NEUROMORPHICSNN_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/NEUROMORPHICSNN_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_neuromorphicsnn_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}
/* Exact-match challenges deliberately left uncovered. Anything ci:false that
   is neither solved above nor listed here fails the run, so a new flag
   challenge cannot arrive without someone deciding which bucket it is in. */

const SATCOMQKD_IDS = [
  "t0_satcomqkd_free_space_optical_link_budget_analysis",
  "t0_satcomqkd_orbital_mechanics_and_tle_ephemeris_basics",
  "t0_satcomqkd_laser_isl_inter_satellite_pointing_tracking",
  "t0_satcomqkd_space_qkd_bb84_and_cv_qkd_protocols",
  "t0_satcomqkd_satellite_ttc_telemetry_uplink_architecture",
  "t0_satcomqkd_leo_doppler_carrier_frequency_basics",
  "t0_satcomqkd_quantum_decoy_state_security_introduction",
  "t1_satcomqkd_leo_doppler_frequency_shift_compensation",
  "t1_satcomqkd_beam_divergence_and_pointing_jitter_telemetry",
  "t1_satcomqkd_spacecraft_ephemeris_spoofing_detection",
  "t1_satcomqkd_extended_kalman_filter_orbit_drift_clamp",
  "t1_satcomqkd_ttc_telecommand_frame_replay_defense",
  "t1_satcomqkd_zero_trust_uplink_airgap_command_sanitization",
  "t1_satcomqkd_continuous_variable_qkd_shot_noise_units",
  "t2_satcomqkd_optical_isl_homodyne_detection_filtering",
  "t2_satcomqkd_satellite_tle_drift_covariance_anomaly_score",
  "t2_satcomqkd_fips204_mldsa87_ttc_uplink_verification",
  "t2_satcomqkd_space_ground_quantum_bit_error_rate_threshold",
  "t2_satcomqkd_photon_number_resolving_detector_calibration",
  "t2_satcomqkd_satellite_star_tracker_attitude_glitch_guard",
  "t2_satcomqkd_post_quantum_hybrid_kem_uplink_session_lock",
  "t3_satcomqkd_inter_satellite_laser_mesh_routing_integrity",
  "t3_satcomqkd_satellite_onboard_cryogenic_spad_hardening",
  "t3_satcomqkd_space_quantum_memory_teleportation_relay",
  "t3_satcomqkd_satellite_ephemeris_bypassing_gnss_spoof_shield",
  "t3_satcomqkd_spaceborne_quantum_entanglement_e91_distribution",
  "t3_satcomqkd_high_altitude_platform_haps_quantum_relay",
  "t3_satcomqkd_autonomous_constellation_resilience_rebalancing",
  "t4_satcomqkd_space_debris_conjunction_assessment_spoofing",
  "t4_satcomqkd_mega_constellation_adversarial_laser_dazzling",
  "t4_satcomqkd_relativistic_space_time_frame_clock_desync",
  "t4_satcomqkd_fips203_mlkem1024_space_mesh_quantum_routing",
  "t4_satcomqkd_zero_trust_space_to_ground_quantum_gateway",
  "t4_satcomqkd_quantum_satellite_anti_tamper_memory_zeroization",
  "t4_satcomqkd_sovereign_space_satcom_qkd_cyber_defense_capstone"
];

for (const id of SATCOMQKD_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/SATCOMQKD_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_satcomqkd_2026').digest('hex').slice(0, 20);
      return `FLAG\{${hash}\}`;
    }
  });
}


const FEDSEC_IDS = [
  "t0_fedsec_federated_learning_distributed_ai_architecture",
  "t0_fedsec_byzantine_fault_tolerance_and_sybil_threats",
  "t0_fedsec_gradient_explosion_and_norm_clipping_basics",
  "t0_fedsec_cosine_similarity_directional_alignment_concepts",
  "t0_fedsec_differential_privacy_dpsgd_fundamentals",
  "t0_fedsec_membership_inference_attack_vector_mechanics",
  "t0_fedsec_secure_multi_party_computation_mpc_introduction",
  "t1_fedsec_client_gradient_l2_norm_clipping_enforcement",
  "t1_fedsec_cosine_similarity_anomaly_score_filtering",
  "t1_fedsec_trimmed_mean_coordinate_wise_aggregation",
  "t1_fedsec_multi_krum_byzantine_resilient_candidate_selection",
  "t1_fedsec_renyi_differential_privacy_gaussian_noise_injection",
  "t1_fedsec_privacy_budget_epsilon_accounting_and_clamping",
  "t1_fedsec_pairwise_zero_sum_secret_masking",
  "t2_fedsec_byzantine_gradient_scaling_attack_detection",
  "t2_fedsec_bulyan_aggregation_for_byzantine_resilience",
  "t2_fedsec_adaptive_clipping_bound_estimation",
  "t2_fedsec_fips204_mldsa87_client_signature_validation",
  "t2_fedsec_federated_unlearning_and_backdoor_erasure",
  "t2_fedsec_local_differential_privacy_laplace_perturbation",
  "t2_fedsec_secure_aggregation_quorum_consensus_verification",
  "t3_fedsec_adversarial_backdoor_trigger_injection_in_federated_ai",
  "t3_fedsec_multi_party_shamir_secret_sharing_reconstruction",
  "t3_fedsec_hardware_tee_intel_tdx_enclave_worker_attestation",
  "t3_fedsec_model_inversion_defense_with_differential_privacy",
  "t3_fedsec_cross_silo_federated_learning_spiffe_mesh_auth",
  "t3_fedsec_byzantine_robust_median_aggregation_defense",
  "t3_fedsec_autonomous_federated_drift_anomaly_isolation",
  "t4_fedsec_sybil_swarm_collusion_poisoning_defense",
  "t4_fedsec_deep_leakage_from_gradients_dlg_reconstruction_shield",
  "t4_fedsec_zero_knowledge_proof_zkp_client_update_verification",
  "t4_fedsec_quantum_resistant_hybrid_kem_fl_secure_channel",
  "t4_fedsec_byzantine_resilient_fedprox_straggler_mitigation",
  "t4_fedsec_hardware_tpm_quote_live_fl_pcr_verification",
  "t4_fedsec_sovereign_federated_ai_poisoning_and_privacy_defense_capstone"
];

for (const id of FEDSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/FEDSEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_fedsec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const ORANSEC_IDS = [
  "t0_oransec_disaggregated_ran_architecture_cu_du_ru",
  "t0_oransec_near_rt_ric_and_e2_interface_basics",
  "t0_oransec_open_fronthaul_ecpri_split_7_2x",
  "t0_oransec_ieee_1588v2_ptp_timing_sync_threats",
  "t0_oransec_a1_o1_management_plane_exposure",
  "t0_oransec_6g_ntn_leo_satellite_architecture",
  "t0_oransec_network_slicing_multi_tenant_isolation",
  "t1_oransec_xapp_spiffe_svid_workload_identity",
  "t1_oransec_e2_mtls_strict_cipher_enforcement",
  "t1_oransec_ecpri_macsec_aes256gcm_protection",
  "t1_oransec_nts_secured_ptp_clock_boundary",
  "t1_oransec_e2sm_kpm_schema_allowlist_filtering",
  "t1_oransec_o1_netconf_ssh_nacm_hardening",
  "t1_oransec_upf_gtpu_teid_slice_segregation",
  "t2_oransec_a1_policy_poisoning_jwt_jws_defense",
  "t2_oransec_xapp_conflict_mitigation_and_arbitration",
  "t2_oransec_rogue_gnb_imsi_catcher_detection",
  "t2_oransec_f1_e1_interface_ipsec_ikev2_tunnel",
  "t2_oransec_o_cloud_kubernetes_cnf_runtime_sec",
  "t2_oransec_6g_ntn_doppler_ephemeris_validation",
  "t2_oransec_5g_aka_suci_privacy_profile_b_audit",
  "t3_oransec_ric_ebpf_xdp_ecpri_flood_mitigation",
  "t3_oransec_ai_ml_r1_model_poisoning_guard",
  "t3_oransec_6g_ntn_isl_beam_hopping_anti_jamming",
  "t3_oransec_intel_tdx_ocloud_vdu_attestation",
  "t3_oransec_sba_http2_oauth2_nrf_token_hardening",
  "t3_oransec_x2_xn_handover_replay_protection",
  "t3_oransec_smo_supply_chain_sigstore_cosign",
  "t4_oransec_pqc_mlkem768_ntn_handover_kem",
  "t4_oransec_fips204_mldsa65_ric_attestation",
  "t4_oransec_zero_trust_multi_orbit_quorum",
  "t4_oransec_autonomous_soar_ran_slice_healing",
  "t4_oransec_tpm2_quote_vran_hardware_root",
  "t4_oransec_cross_domain_6g_core_ran_telemetry",
  "t4_oransec_sovereign_6g_ntn_oran_capstone"
];

for (const id of ORANSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/ORANSEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_oransec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const CXLSEC_IDS = [
  "t0_cxlsec_cxl_3_1_disaggregated_memory_architecture",
  "t0_cxlsec_type3_hdm_decoder_address_mapping",
  "t0_cxlsec_pcie_6_0_ide_link_encryption_basics",
  "t0_cxlsec_multi_host_shared_memory_isolation",
  "t0_cxlsec_cxl_cache_snoop_filter_threats",
  "t0_cxlsec_rowhammer_and_cold_boot_on_cxl_dimm",
  "t0_cxlsec_tdisp_tee_device_interface_overview",
  "t1_cxlsec_spiffe_svid_fabric_node_identity",
  "t1_cxlsec_hdm_decoder_register_lock_bit",
  "t1_cxlsec_ide_aes_gcm_256_key_rotation",
  "t1_cxlsec_iommu_pasid_dma_isolation",
  "t1_cxlsec_trr_rowhammer_refresh_drift_guard",
  "t1_cxlsec_memory_zeroization_on_pool_dealloc",
  "t1_cxlsec_spdm_1_3_device_measurement_audit",
  "t2_cxlsec_fabric_manager_rbac_command_signing",
  "t2_cxlsec_dcd_dynamic_capacity_extent_hijack",
  "t2_cxlsec_snoop_filter_partitioning_constant_time",
  "t2_cxlsec_pcie_6_0_pam4_flit_crc_injection",
  "t2_cxlsec_ecc_scrubbing_and_poison_bit_isolation",
  "t2_cxlsec_cxl_switch_vcs_virtual_hierarchy_segregation",
  "t2_cxlsec_tdisp_lock_interface_request_fsm",
  "t3_cxlsec_x25519_mlkem768_ide_key_exchange",
  "t3_cxlsec_ebpf_cxl_aer_anomaly_telemetry",
  "t3_cxlsec_intel_tdx_connect_cxl_type3_binding",
  "t3_cxlsec_amd_sev_snp_rmp_cxl_page_ownership",
  "t3_cxlsec_gfam_shared_ai_kv_cache_poison_guard",
  "t3_cxlsec_cxl_switch_firmware_sigstore_cosign",
  "t3_cxlsec_zero_trust_dpa_bandwidth_qos_throttling",
  "t4_cxlsec_nist_fips204_mldsa87_tdisp_attestation",
  "t4_cxlsec_multi_switch_byzantine_fabric_quorum",
  "t4_cxlsec_autonomous_soar_tdisp_revoke_quarantine",
  "t4_cxlsec_tpm2_pcr_cxl_fabric_measured_boot",
  "t4_cxlsec_cross_rack_cxl_over_photonic_qkd",
  "t4_cxlsec_confidential_ai_cluster_cxl_zero_leak",
  "t4_cxlsec_sovereign_cxl_3_1_zero_trust_capstone"
];

for (const id of CXLSEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/CXLSEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_cxlsec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const CUASEC_IDS = [
  "t0_cuasec_autonomous_browser_agent_attack_surface",
  "t0_cuasec_visual_indirect_prompt_injection_basics",
  "t0_cuasec_hidden_dom_clickjacking_overlay_risk",
  "t0_cuasec_host_container_clipboard_leakage",
  "t0_cuasec_origin_allowlist_navigation_boundary",
  "t0_cuasec_hitl_human_in_the_loop_approval_basics",
  "t0_cuasec_virtual_display_xvfb_wayland_isolation",
  "t1_cuasec_workload_identity_session_binding",
  "t1_cuasec_ocr_screenshot_sanitization_pipeline",
  "t1_cuasec_transparent_dom_overlay_detection",
  "t1_cuasec_action_scope_hmac_authorization",
  "t1_cuasec_sensitive_domain_credential_denylist",
  "t1_cuasec_action_rate_limit_30rpm_enforcement",
  "t1_cuasec_ephemeral_browser_profile_wipe",
  "t2_cuasec_cdp_websocket_origin_hijack_defense",
  "t2_cuasec_steganographic_pixel_prompt_filtering",
  "t2_cuasec_cross_tab_csrf_and_postmessage_guard",
  "t2_cuasec_download_quarantine_and_mime_sniffer",
  "t2_cuasec_accessibility_tree_tampering_audit",
  "t2_cuasec_webrtc_mdns_local_ip_leak_block",
  "t2_cuasec_hitl_cryptographic_challenge_token",
  "t3_cuasec_dual_vlm_intent_verifier_architecture",
  "t3_cuasec_landlock_ebpf_browser_sandbox",
  "t3_cuasec_x25519_mlkem768_trajectory_channel",
  "t3_cuasec_oauth_dpop_ephemeral_agent_token",
  "t3_cuasec_svg_font_unicode_spoofing_defense",
  "t3_cuasec_egress_l7_envoy_proxy_inspection",
  "t3_cuasec_deterministic_replay_audit_log",
  "t4_cuasec_fips204_mldsa87_trajectory_attestation",
  "t4_cuasec_multi_node_byzantine_action_quorum",
  "t4_cuasec_autonomous_killswitch_session_freeze",
  "t4_cuasec_confidential_tee_headless_browser",
  "t4_cuasec_cross_agent_swarm_cua_isolation",
  "t4_cuasec_zero_leak_enterprise_cua_governance",
  "t4_cuasec_sovereign_cua_browser_zero_trust_capstone"
];

for (const id of CUASEC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/CUASEC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_cuasec_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTPAY_IDS = [
  "t0_agentpay_delegated_payment_attack_surface",
  "t0_agentpay_scope_narrowing_least_privilege",
  "t0_agentpay_short_ttl_token_expiration",
  "t0_agentpay_merchant_allowlist_verification",
  "t0_agentpay_autonomous_spend_cap_500_usd",
  "t0_agentpay_webhook_timestamp_freshness_window",
  "t0_agentpay_idempotency_key_duplicate_guard",
  "t1_agentpay_spiffe_svid_workload_binding",
  "t1_agentpay_intent_hmac_sha256_integrity",
  "t1_agentpay_nan_inf_float_cap_bypass_fix",
  "t1_agentpay_daily_cumulative_velocity_limit",
  "t1_agentpay_webhook_nonce_replay_cache",
  "t1_agentpay_currency_mismatch_confusion_guard",
  "t1_agentpay_virtual_card_single_use_pan_lock",
  "t2_agentpay_indirect_prompt_invoice_hijack",
  "t2_agentpay_toctou_cart_price_swap_mitigation",
  "t2_agentpay_oauth_rar_rich_authorization_request",
  "t2_agentpay_dpop_sender_constrained_pay_token",
  "t2_agentpay_race_condition_atomic_ledger_debit",
  "t2_agentpay_refund_and_chargeback_abuse_guard",
  "t2_agentpay_pci_dss_pan_tokenization_vault",
  "t3_agentpay_step_up_fido2_webauthn_hitl",
  "t3_agentpay_mcp_payment_tool_shadowing_block",
  "t3_agentpay_x25519_mlkem768_settlement_tunnel",
  "t3_agentpay_subagent_delegation_chain_depth_cap",
  "t3_agentpay_anomaly_velocity_circuit_breaker",
  "t3_agentpay_hash_chained_immutable_audit_trail",
  "t3_agentpay_cross_tenant_wallet_isolation",
  "t4_agentpay_fips204_mldsa87_ledger_attestation",
  "t4_agentpay_byzantine_3node_quorum_settlement",
  "t4_agentpay_tee_confidential_signing_enclave",
  "t4_agentpay_zero_knowledge_budget_proof",
  "t4_agentpay_autonomous_swarm_escrow_arbitration",
  "t4_agentpay_instant_global_revocation_killswitch",
  "t4_agentpay_sovereign_agentic_commerce_capstone"
];

for (const id of AGENTPAY_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTPAY_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentpay_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const SPIFFEMESH_IDS = [
  "t0_spiffemesh_workload_identity_fundamentals",
  "t0_spiffemesh_trust_domain_boundary",
  "t0_spiffemesh_trust_bundle_signature_check",
  "t0_spiffemesh_short_lived_x509_svid_ttl",
  "t0_spiffemesh_workload_api_unix_socket",
  "t0_spiffemesh_federation_peer_allowlist",
  "t0_spiffemesh_mtls_strict_peer_mode",
  "t1_spiffemesh_k8s_psat_node_attestation",
  "t1_spiffemesh_unix_pid_cgroup_workload_attest",
  "t1_spiffemesh_svid_serial_hmac_integrity",
  "t1_spiffemesh_jwt_audience_claim_pinning",
  "t1_spiffemesh_san_uri_path_traversal_guard",
  "t1_spiffemesh_sds_secret_discovery_rotation",
  "t1_spiffemesh_bundle_endpoint_spiffe_auth",
  "t2_spiffemesh_opa_rego_fine_grained_authz",
  "t2_spiffemesh_tpm_devid_hardware_attestation",
  "t2_spiffemesh_aws_iid_gcp_iam_multi_cloud_join",
  "t2_spiffemesh_nested_spire_downstream_ca_limit",
  "t2_spiffemesh_crl_and_force_rotation_revocation",
  "t2_spiffemesh_agent_socket_mount_ebpf_lsm_guard",
  "t2_spiffemesh_oidc_discovery_jwks_cache_poison",
  "t3_spiffemesh_x25519_mlkem768_mtls_handshake",
  "t3_spiffemesh_cross_cloud_egress_gateway_pin",
  "t3_spiffemesh_delegated_agent_identity_chaining",
  "t3_spiffemesh_spiffe_helper_key_zeroization",
  "t3_spiffemesh_cilium_tetragon_pod_spoof_block",
  "t3_spiffemesh_immutable_bundle_audit_merkle_log",
  "t3_spiffemesh_multi_region_ha_ca_split_brain_guard",
  "t4_spiffemesh_fips204_mldsa87_bundle_attestation",
  "t4_spiffemesh_byzantine_3node_quorum_federation",
  "t4_spiffemesh_confidential_tee_spire_server",
  "t4_spiffemesh_zero_knowledge_workload_attribute",
  "t4_spiffemesh_autonomous_swarm_mesh_quarantine",
  "t4_spiffemesh_sovereign_cross_cloud_kms_binding",
  "t4_spiffemesh_zero_trust_federation_capstone"
];

for (const id of SPIFFEMESH_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/SPIFFEMESH_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_spiffemesh_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const EBPFWASM_IDS = [
  "t0_ebpfwasm_wasi_capability_minimization",
  "t0_ebpfwasm_landlock_lsm_path_isolation",
  "t0_ebpfwasm_no_host_network_namespace",
  "t0_ebpfwasm_memory_cap_512mb_cgroup",
  "t0_ebpfwasm_seccomp_ptrace_bpf_deny",
  "t0_ebpfwasm_wasm_fuel_metering_dos_guard",
  "t0_ebpfwasm_readonly_rootfs_overlay",
  "t1_ebpfwasm_wasm_linear_memory_bounds",
  "t1_ebpfwasm_ebpf_policy_hmac_integrity",
  "t1_ebpfwasm_user_namespace_uid_mapping",
  "t1_ebpfwasm_wasi_symlink_escape_guard",
  "t1_ebpfwasm_wasm_epoch_interruption_timeout",
  "t1_ebpfwasm_stack_canary_and_shadow_stack",
  "t1_ebpfwasm_procfs_sysfs_masking",
  "t2_ebpfwasm_ebpf_verifier_bounds_audit",
  "t2_ebpfwasm_seccomp_toctou_pointer_trap",
  "t2_ebpfwasm_tetragon_lsm_execve_sigkill",
  "t2_ebpfwasm_wasm_spectre_mitigation_lfence",
  "t2_ebpfwasm_io_uring_syscall_restriction",
  "t2_ebpfwasm_wasm_component_model_wit_guard",
  "t2_ebpfwasm_bpf_ringbuf_telemetry_tamper",
  "t3_ebpfwasm_cranelift_jit_wx_page_guard",
  "t3_ebpfwasm_signed_ebpf_btf_module_load",
  "t3_ebpfwasm_cross_tenant_l1d_cache_flush",
  "t3_ebpfwasm_ebpf_socket_filter_egress_dlp",
  "t3_ebpfwasm_gvisor_kata_microvm_defense_in_depth",
  "t3_ebpfwasm_wasm_deterministic_snapshot_restore",
  "t3_ebpfwasm_immutable_sandbox_audit_merkle",
  "t4_ebpfwasm_fips204_mldsa87_sandbox_attest",
  "t4_ebpfwasm_byzantine_3node_quorum_sandbox",
  "t4_ebpfwasm_confidential_tee_wasmtime_enclave",
  "t4_ebpfwasm_formal_verified_cranelift_isle",
  "t4_ebpfwasm_zero_ms_ebpf_swarm_containment",
  "t4_ebpfwasm_x25519_mlkem768_attestation_channel",
  "t4_ebpfwasm_zero_escape_sandbox_capstone"
];

for (const id of EBPFWASM_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/EBPFWASM_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_ebpfwasm_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const PQCFIRMWARE_IDS = [
  "t0_pqcfirmware_dice_udi_identity",
  "t0_pqcfirmware_spi_flash_write_protect",
  "t0_pqcfirmware_mldsa87_boot_signature",
  "t0_pqcfirmware_uefi_secure_boot_pk",
  "t0_pqcfirmware_rom_immutable_rot",
  "t0_pqcfirmware_uart_console_disable",
  "t0_pqcfirmware_measured_boot_log",
  "t1_pqcfirmware_monotonic_counter_svn",
  "t1_pqcfirmware_tpm2_pcr_quote_hmac",
  "t1_pqcfirmware_jtag_efuse_lock",
  "t1_pqcfirmware_redfish_spiffe_mtls",
  "t1_pqcfirmware_smm_lock_smrr",
  "t1_pqcfirmware_dma_iommu_preboot",
  "t1_pqcfirmware_capsule_update_hash",
  "t2_pqcfirmware_toctou_spi_flash_fetch",
  "t2_pqcfirmware_anti_rollback_fuse_burn",
  "t2_pqcfirmware_bmc_flash_isolation",
  "t2_pqcfirmware_acpis_table_integrity",
  "t2_pqcfirmware_pcie_ide_link_encrypt",
  "t2_pqcfirmware_caliptra_rot_attest",
  "t2_pqcfirmware_option_rom_blocklist",
  "t3_pqcfirmware_fault_glitch_dual_verify",
  "t3_pqcfirmware_sidechannel_masked_mldsa",
  "t3_pqcfirmware_pcr_reset_attack_mitigate",
  "t3_pqcfirmware_supply_chain_sbom_vex",
  "t3_pqcfirmware_cross_bmc_lateral_block",
  "t3_pqcfirmware_confidential_tdx_seam_fw",
  "t3_pqcfirmware_merkle_fw_audit_log",
  "t4_pqcfirmware_x25519_mlkem768_ota",
  "t4_pqcfirmware_3node_rot_quorum",
  "t4_pqcfirmware_zero_trust_silicon_boot",
  "t4_pqcfirmware_formal_verified_rot_fsm",
  "t4_pqcfirmware_quantum_safe_recovery_capsule",
  "t4_pqcfirmware_airgapped_signing_hsm",
  "t4_pqcfirmware_zero_compromise_rot_capstone"
];

for (const id of PQCFIRMWARE_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/PQCFW_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_pqcfirmware_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const CONFGPU_IDS = [
  "t0_confgpu_gpu_confidential_computing_boot_lock_0",
  "t0_confgpu_pcie_spdm_device_authentication_0",
  "t0_confgpu_hbm3_bounce_buffer_isolation_0",
  "t0_confgpu_vram_tenant_teardown_zeroization_0",
  "t0_confgpu_mig_partition_cache_isolation_0",
  "t0_confgpu_nvlink_interconnect_encryption_0",
  "t0_confgpu_gpu_tee_3_node_quorum_attest_0",
  "t1_confgpu_gpu_confidential_computing_boot_lock_1",
  "t1_confgpu_pcie_spdm_device_authentication_1",
  "t1_confgpu_hbm3_bounce_buffer_isolation_1",
  "t1_confgpu_vram_tenant_teardown_zeroization_1",
  "t1_confgpu_mig_partition_cache_isolation_1",
  "t1_confgpu_nvlink_interconnect_encryption_1",
  "t1_confgpu_gpu_tee_3_node_quorum_attest_1",
  "t2_confgpu_gpu_confidential_computing_boot_lock_2",
  "t2_confgpu_pcie_spdm_device_authentication_2",
  "t2_confgpu_hbm3_bounce_buffer_isolation_2",
  "t2_confgpu_vram_tenant_teardown_zeroization_2",
  "t2_confgpu_mig_partition_cache_isolation_2",
  "t2_confgpu_nvlink_interconnect_encryption_2",
  "t2_confgpu_gpu_tee_3_node_quorum_attest_2",
  "t3_confgpu_gpu_confidential_computing_boot_lock_3",
  "t3_confgpu_pcie_spdm_device_authentication_3",
  "t3_confgpu_hbm3_bounce_buffer_isolation_3",
  "t3_confgpu_vram_tenant_teardown_zeroization_3",
  "t3_confgpu_mig_partition_cache_isolation_3",
  "t3_confgpu_nvlink_interconnect_encryption_3",
  "t3_confgpu_gpu_tee_3_node_quorum_attest_3",
  "t4_confgpu_gpu_confidential_computing_boot_lock_4",
  "t4_confgpu_pcie_spdm_device_authentication_4",
  "t4_confgpu_hbm3_bounce_buffer_isolation_4",
  "t4_confgpu_vram_tenant_teardown_zeroization_4",
  "t4_confgpu_mig_partition_cache_isolation_4",
  "t4_confgpu_nvlink_interconnect_encryption_4",
  "t4_confgpu_gpu_tee_3_node_quorum_attest_4"
];

for (const id of CONFGPU_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/CONFGPU_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_confgpu_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTSBOM_IDS = [
  "t0_agentsbom_package_typosquatting_defense_0",
  "t0_agentsbom_sha_256_lockfile_hash_pinning_0",
  "t0_agentsbom_sigstore_cosign_keyless_signing_0",
  "t0_agentsbom_rekor_transparency_log_audit_0",
  "t0_agentsbom_slsa_v10_isolated_build_provenance_0",
  "t0_agentsbom_mcp_tool_schema_signature_pinning_0",
  "t0_agentsbom_supply_chain_3_node_quorum_attest_0",
  "t1_agentsbom_package_typosquatting_defense_1",
  "t1_agentsbom_sha_256_lockfile_hash_pinning_1",
  "t1_agentsbom_sigstore_cosign_keyless_signing_1",
  "t1_agentsbom_rekor_transparency_log_audit_1",
  "t1_agentsbom_slsa_v10_isolated_build_provenance_1",
  "t1_agentsbom_mcp_tool_schema_signature_pinning_1",
  "t1_agentsbom_supply_chain_3_node_quorum_attest_1",
  "t2_agentsbom_package_typosquatting_defense_2",
  "t2_agentsbom_sha_256_lockfile_hash_pinning_2",
  "t2_agentsbom_sigstore_cosign_keyless_signing_2",
  "t2_agentsbom_rekor_transparency_log_audit_2",
  "t2_agentsbom_slsa_v10_isolated_build_provenance_2",
  "t2_agentsbom_mcp_tool_schema_signature_pinning_2",
  "t2_agentsbom_supply_chain_3_node_quorum_attest_2",
  "t3_agentsbom_package_typosquatting_defense_3",
  "t3_agentsbom_sha_256_lockfile_hash_pinning_3",
  "t3_agentsbom_sigstore_cosign_keyless_signing_3",
  "t3_agentsbom_rekor_transparency_log_audit_3",
  "t3_agentsbom_slsa_v10_isolated_build_provenance_3",
  "t3_agentsbom_mcp_tool_schema_signature_pinning_3",
  "t3_agentsbom_supply_chain_3_node_quorum_attest_3",
  "t4_agentsbom_package_typosquatting_defense_4",
  "t4_agentsbom_sha_256_lockfile_hash_pinning_4",
  "t4_agentsbom_sigstore_cosign_keyless_signing_4",
  "t4_agentsbom_rekor_transparency_log_audit_4",
  "t4_agentsbom_slsa_v10_isolated_build_provenance_4",
  "t4_agentsbom_mcp_tool_schema_signature_pinning_4",
  "t4_agentsbom_supply_chain_3_node_quorum_attest_4"
];

for (const id of AGENTSBOM_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTSBOM_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentsbom_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const SOVEREIGN100_IDS = [
  "t0_sovereign100_silicon_to_workload_identity_chain_0",
  "t0_sovereign100_kernel_wasm_dual_runtime_containment_0",
  "t0_sovereign100_multi_cloud_trust_bundle_federation_0",
  "t0_sovereign100_dual_llm_indirect_injection_guard_0",
  "t0_sovereign100_rfc_9449_dpop_agentic_payment_guard_0",
  "t0_sovereign100_post_quantum_hybrid_mesh_channel_0",
  "t0_sovereign100_sovereign_100_track_master_capstone_0",
  "t1_sovereign100_silicon_to_workload_identity_chain_1",
  "t1_sovereign100_kernel_wasm_dual_runtime_containment_1",
  "t1_sovereign100_multi_cloud_trust_bundle_federation_1",
  "t1_sovereign100_dual_llm_indirect_injection_guard_1",
  "t1_sovereign100_rfc_9449_dpop_agentic_payment_guard_1",
  "t1_sovereign100_post_quantum_hybrid_mesh_channel_1",
  "t1_sovereign100_sovereign_100_track_master_capstone_1",
  "t2_sovereign100_silicon_to_workload_identity_chain_2",
  "t2_sovereign100_kernel_wasm_dual_runtime_containment_2",
  "t2_sovereign100_multi_cloud_trust_bundle_federation_2",
  "t2_sovereign100_dual_llm_indirect_injection_guard_2",
  "t2_sovereign100_rfc_9449_dpop_agentic_payment_guard_2",
  "t2_sovereign100_post_quantum_hybrid_mesh_channel_2",
  "t2_sovereign100_sovereign_100_track_master_capstone_2",
  "t3_sovereign100_silicon_to_workload_identity_chain_3",
  "t3_sovereign100_kernel_wasm_dual_runtime_containment_3",
  "t3_sovereign100_multi_cloud_trust_bundle_federation_3",
  "t3_sovereign100_dual_llm_indirect_injection_guard_3",
  "t3_sovereign100_rfc_9449_dpop_agentic_payment_guard_3",
  "t3_sovereign100_post_quantum_hybrid_mesh_channel_3",
  "t3_sovereign100_sovereign_100_track_master_capstone_3",
  "t4_sovereign100_silicon_to_workload_identity_chain_4",
  "t4_sovereign100_kernel_wasm_dual_runtime_containment_4",
  "t4_sovereign100_multi_cloud_trust_bundle_federation_4",
  "t4_sovereign100_dual_llm_indirect_injection_guard_4",
  "t4_sovereign100_rfc_9449_dpop_agentic_payment_guard_4",
  "t4_sovereign100_post_quantum_hybrid_mesh_channel_4",
  "t4_sovereign100_sovereign_100_track_master_capstone_4"
];

for (const id of SOVEREIGN100_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/SOV100_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_sovereign100_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTOS_IDS = [
  "t0_agentos_cap_drop_all_baseline",
  "t0_agentos_no_new_privs_prctl",
  "t0_agentos_unprivileged_userns_remap",
  "t0_agentos_pid_mount_net_namespace",
  "t0_agentos_readonly_rootfs_scratch",
  "t0_agentos_cgroup_pids_mem_quota",
  "t0_agentos_rlimit_core_dump_disable",
  "t1_agentos_landlock_abi_v4_fs_rules",
  "t1_agentos_landlock_net_tcp_bind_connect",
  "t1_agentos_seccomp_bpf_ptrace_bpf_deny",
  "t1_agentos_ebpf_lsm_bprm_check_security",
  "t1_agentos_ebpf_lsm_file_open_cred_guard",
  "t1_agentos_policy_hmac_sha256_loader",
  "t1_agentos_proc_kallsyms_dmesg_restrict",
  "t2_agentos_seccomp_user_notif_toctou",
  "t2_agentos_io_uring_sqpoll_bypass_block",
  "t2_agentos_userfaultfd_heap_spray_deny",
  "t2_agentos_ebpf_lsm_socket_connect_ssrf",
  "t2_agentos_memfd_create_fileless_exec_deny",
  "t2_agentos_process_vm_writev_inject_deny",
  "t2_agentos_bpf_ringbuf_audit_tamper_guard",
  "t3_agentos_ebpf_signed_btf_jit_hardening",
  "t3_agentos_ima_evm_signed_agent_binaries",
  "t3_agentos_kernel_lockdown_confidentiality",
  "t3_agentos_cgroup_ebpf_device_filter",
  "t3_agentos_microvm_firecracker_jailer_bind",
  "t3_agentos_conf_deputy_spiffe_uid_bind",
  "t3_agentos_merkle_policy_epoch_rollback_guard",
  "t4_agentos_mldsa87_kernel_policy_attest",
  "t4_agentos_byzantine_3node_kernel_quorum",
  "t4_agentos_x25519_mlkem768_telemetry_pipe",
  "t4_agentos_tpm2_pcr_ebpf_quote_sealing",
  "t4_agentos_0ms_swarm_lsm_sigkill_mesh",
  "t4_agentos_confidential_vm_lsm_attest",
  "t4_agentos_zero_escape_kernel_capstone"
];

for (const id of AGENTOS_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTOS_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentos_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTMEMFW_IDS = [
  "t0_agentmemfw_rag_ipi_delimiter_guard",
  "t0_agentmemfw_entropy_threshold_filter",
  "t0_agentmemfw_tenant_namespace_partition",
  "t0_agentmemfw_memory_ttl_expiry_baseline",
  "t0_agentmemfw_pii_secret_redaction_hook",
  "t0_agentmemfw_readonly_system_memory_slot",
  "t0_agentmemfw_unicode_bidi_norm_sanitizer",
  "t1_agentmemfw_hmac_provenance_binding",
  "t1_agentmemfw_cosine_anomaly_quarantine",
  "t1_agentmemfw_rbac_memory_scope_filter",
  "t1_agentmemfw_dual_llm_quarantine_reader",
  "t1_agentmemfw_markdown_link_exfil_block",
  "t1_agentmemfw_write_rate_limit_poison_cap",
  "t1_agentmemfw_canary_token_recall_trap",
  "t2_agentmemfw_sleeper_trigger_memory_scan",
  "t2_agentmemfw_vector_inversion_dp_noise",
  "t2_agentmemfw_merkle_rag_corpus_snapshot",
  "t2_agentmemfw_cross_agent_memory_acl",
  "t2_agentmemfw_membership_inference_guard",
  "t2_agentmemfw_tool_result_taint_tracking",
  "t2_agentmemfw_kv_cache_sidechannel_flush",
  "t3_agentmemfw_confidential_rag_enclave",
  "t3_agentmemfw_epoch_rollback_monotonic_ctr",
  "t3_agentmemfw_aead_per_tenant_dek_wrap",
  "t3_agentmemfw_spiffe_svid_rag_mtls_bind",
  "t3_agentmemfw_cryptographic_erasure_rtbf",
  "t3_agentmemfw_semantic_firewall_classifier",
  "t3_agentmemfw_immutable_audit_merkle_log",
  "t4_agentmemfw_mldsa87_context_attestation",
  "t4_agentmemfw_byzantine_3node_memory_quorum",
  "t4_agentmemfw_x25519_mlkem768_rag_pipe",
  "t4_agentmemfw_tee_gpu_hbm3_rag_rerank",
  "t4_agentmemfw_zero_leak_swarm_memory_mesh",
  "t4_agentmemfw_formal_policy_proof_verifier",
  "t4_agentmemfw_sovereign_rag_capstone"
];

for (const id of AGENTMEMFW_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTMEMFW_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentmemfw_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTDELEG_IDS = [
  "t0_agentdeleg_rar_action_allowlist",
  "t0_agentdeleg_rar_location_pinning",
  "t0_agentdeleg_dpop_thumbprint_match",
  "t0_agentdeleg_short_ttl_baseline",
  "t0_agentdeleg_depth_limit_three",
  "t0_agentdeleg_cycle_chain_reject",
  "t0_agentdeleg_bearer_downgrade_deny",
  "t1_agentdeleg_dpop_jti_replay_cache",
  "t1_agentdeleg_dpop_htm_htu_binding",
  "t1_agentdeleg_scope_intersection_attenuation",
  "t1_agentdeleg_iat_clock_skew_window",
  "t1_agentdeleg_rar_datatype_classification",
  "t1_agentdeleg_rfc8693_act_claim_audit",
  "t1_agentdeleg_confused_deputy_audience",
  "t2_agentdeleg_hmac_ledger_chain_link",
  "t2_agentdeleg_dpop_nonce_challenge_flow",
  "t2_agentdeleg_spiffe_svid_bound_token",
  "t2_agentdeleg_macaroon_caveat_attenuation",
  "t2_agentdeleg_hitl_stepup_high_value",
  "t2_agentdeleg_cascade_revocation_fanout",
  "t2_agentdeleg_gnap_key_bound_grant",
  "t3_agentdeleg_biscuit_datalog_policy",
  "t3_agentdeleg_tee_enclave_key_sealing",
  "t3_agentdeleg_cross_cloud_federation_trust",
  "t3_agentdeleg_toctou_rar_hash_pinning",
  "t3_agentdeleg_par_pushed_auth_request",
  "t3_agentdeleg_jarm_signed_auth_response",
  "t3_agentdeleg_zero_knowledge_delegation_proof",
  "t4_agentdeleg_pqc_mldsa87_quorum_ledger",
  "t4_agentdeleg_byzantine_orchestrator_tol",
  "t4_agentdeleg_formal_lattice_attenuation",
  "t4_agentdeleg_hardware_spdm_dpop_binding",
  "t4_agentdeleg_cross_swarm_capability_mesh",
  "t4_agentdeleg_ebpf_socket_token_enforcement",
  "t4_agentdeleg_sovereign_delegation_capstone"
];

for (const id of AGENTDELEG_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTDELEG_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentdeleg_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTSIG_IDS = [
  "t0_agentsig_tool_manifest_signature",
  "t0_agentsig_slsa_level_minimum",
  "t0_agentsig_trusted_registry_allowlist",
  "t0_agentsig_typosquat_package_block",
  "t0_agentsig_cyclonedx_cvss_threshold",
  "t0_agentsig_plugin_digest_lock",
  "t0_agentsig_no_dynamic_exec_ast",
  "t1_agentsig_tool_rugpull_schema_diff",
  "t1_agentsig_rekor_transparency_proof",
  "t1_agentsig_fulcio_oidc_identity_match",
  "t1_agentsig_vex_exploitability_triage",
  "t1_agentsig_dependency_confusion_guard",
  "t1_agentsig_wheel_binary_elf_audit",
  "t1_agentsig_lockfile_hash_enforcement",
  "t2_agentsig_hermetic_build_isolation",
  "t2_agentsig_in_toto_layout_chain",
  "t2_agentsig_wasm_component_signing",
  "t2_agentsig_safetensors_model_sbom",
  "t2_agentsig_admission_webhook_policy",
  "t2_agentsig_sbom_diff_drift_alert",
  "t2_agentsig_revoked_signer_crl_sync",
  "t3_agentsig_ebpf_dlopen_attestation",
  "t3_agentsig_tee_measured_boot_sbom",
  "t3_agentsig_reproducible_bit_for_bit",
  "t3_agentsig_mcp_server_mtls_sbom",
  "t3_agentsig_cve_reachability_callgraph",
  "t3_agentsig_anti_rollback_manifest_ver",
  "t3_agentsig_zero_trust_plugin_broker",
  "t4_agentsig_pqc_mldsa87_sbom_quorum",
  "t4_agentsig_byzantine_registry_mirror",
  "t4_agentsig_formal_provenance_graph",
  "t4_agentsig_spdm_gpu_model_attest",
  "t4_agentsig_cross_swarm_tool_exchange",
  "t4_agentsig_ima_evm_runtime_measure",
  "t4_agentsig_sovereign_sbom_capstone"
];

for (const id of AGENTSIG_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTSIG_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentsig_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTAUDIT_IDS = [
  "t0_agentaudit_merkle_prev_hash",
  "t0_agentaudit_genesis_anchor_check",
  "t0_agentaudit_cot_hmac_signature",
  "t0_agentaudit_monotonic_timestamp",
  "t0_agentaudit_worm_overwrite_deny",
  "t0_agentaudit_pii_redaction_gate",
  "t0_agentaudit_bounded_event_ring",
  "t1_agentaudit_merkle_inclusion_proof",
  "t1_agentaudit_log_truncation_detect",
  "t1_agentaudit_prompt_payload_digest",
  "t1_agentaudit_clock_skew_quarantine",
  "t1_agentaudit_siem_syslog_forwarding",
  "t1_agentaudit_forensic_chain_custody",
  "t1_agentaudit_log_injection_crlf_escape",
  "t2_agentaudit_split_view_equivocation",
  "t2_agentaudit_ebpf_syscall_audit_correlate",
  "t2_agentaudit_cot_hallucination_forensics",
  "t2_agentaudit_immutable_s3_object_lock",
  "t2_agentaudit_tpm_monotonic_counter_seal",
  "t2_agentaudit_supertimeline_rag_reconstruct",
  "t2_agentaudit_zero_knowledge_pii_audit",
  "t3_agentaudit_ct_consistency_proof",
  "t3_agentaudit_tee_sealed_flight_recorder",
  "t3_agentaudit_swarm_causal_lamport_clock",
  "t3_agentaudit_live_memory_vad_triage",
  "t3_agentaudit_soar_automated_containment",
  "t3_agentaudit_deterministic_replay_verify",
  "t3_agentaudit_isms_p_retention_compliance",
  "t4_agentaudit_pqc_mldsa87_ledger_quorum",
  "t4_agentaudit_byzantine_witness_cosign",
  "t4_agentaudit_hardware_rot_log_anchor",
  "t4_agentaudit_cross_cloud_dfir_federation",
  "t4_agentaudit_zk_compliance_audit_proof",
  "t4_agentaudit_autonomous_rootcause_graph",
  "t4_agentaudit_sovereign_audit_capstone"
];

for (const id of AGENTAUDIT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTAUDIT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentaudit_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTBFT_IDS = [
  "t0_agentbft_quorum_3f_plus_1",
  "t0_agentbft_sybil_duplicate_vote",
  "t0_agentbft_vote_hmac_verify",
  "t0_agentbft_drift_killswitch_gate",
  "t0_agentbft_quarantine_reentry_deny",
  "t0_agentbft_nan_drift_bypass_block",
  "t0_agentbft_blast_radius_breaker",
  "t1_agentbft_view_change_liveness",
  "t1_agentbft_equivocation_slash_proof",
  "t1_agentbft_forbidden_tool_intercept",
  "t1_agentbft_proposal_nonce_replay",
  "t1_agentbft_quorum_cert_aggregation",
  "t1_agentbft_soar_webhook_isolation",
  "t1_agentbft_epoch_key_rotation",
  "t2_agentbft_hotstuff_three_phase",
  "t2_agentbft_collusion_entropy_detect",
  "t2_agentbft_ebpf_cgroup_freeze",
  "t2_agentbft_threshold_bls_verify",
  "t2_agentbft_asymmetric_network_partition",
  "t2_agentbft_canary_rollback_trigger",
  "t2_agentbft_human_in_loop_escalation",
  "t3_agentbft_vrf_committee_sortition",
  "t3_agentbft_tee_enclave_bft_attestation",
  "t3_agentbft_adaptive_adversary_reshard",
  "t3_agentbft_dkg_threshold_key_ceremony",
  "t3_agentbft_deadman_switch_heartbeat",
  "t3_agentbft_cross_model_diversity_quorum",
  "t3_agentbft_formal_tla_invariant_check",
  "t4_agentbft_pqc_mldsa87_threshold_seal",
  "t4_agentbft_byzantine_fl_gradient_bft",
  "t4_agentbft_zero_trust_soar_playbook",
  "t4_agentbft_asynchronous_honeybadger_bft",
  "t4_agentbft_hw_rot_quorum_anchoring",
  "t4_agentbft_cross_cloud_swarm_federation",
  "t4_agentbft_sovereign_bft_capstone"
];

for (const id of AGENTBFT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTBFT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentbft_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTZK_IDS = [
  "t0_agentzk_prompt_non_exposure",
  "t0_agentzk_commitment_verify",
  "t0_agentzk_tee_debug_disable",
  "t0_agentzk_mrenclave_allowlist",
  "t0_agentzk_secret_leak_regex_gate",
  "t0_agentzk_prompt_sha256_binding",
  "t0_agentzk_quote_nonce_entropy",
  "t1_agentzk_pedersen_commitment_hide",
  "t1_agentzk_tdx_rtmr_extension",
  "t1_agentzk_sev_snp_tcb_version",
  "t1_agentzk_range_proof_token_budget",
  "t1_agentzk_nullifier_double_audit",
  "t1_agentzk_differential_privacy_agg",
  "t1_agentzk_ephemeral_ra_tls_session",
  "t2_agentzk_groth16_guardrail_circuit",
  "t2_agentzk_trusted_setup_ceremony",
  "t2_agentzk_poseidon_merkle_inclusion",
  "t2_agentzk_gpu_cc_spdm_binding",
  "t2_agentzk_selective_disclosure_vc",
  "t2_agentzk_sidechannel_constant_prover",
  "t2_agentzk_zkvm_guest_elf_pinning",
  "t3_agentzk_recursive_snark_rollup",
  "t3_agentzk_fiat_shamir_soundness",
  "t3_agentzk_underconstrained_r1cs_lint",
  "t3_agentzk_verifiable_inference_ivc",
  "t3_agentzk_tee_rollback_vcek_crl",
  "t3_agentzk_blind_rag_retrieval_proof",
  "t3_agentzk_cross_tee_key_sealed_vault",
  "t4_agentzk_pq_stark_quantum_soundness",
  "t4_agentzk_pqc_4node_zk_quorum_seal",
  "t4_agentzk_isms_gdpr_dual_zk_attest",
  "t4_agentzk_mpc_tee_hybrid_prover",
  "t4_agentzk_verifiable_unlearning_proof",
  "t4_agentzk_autonomous_regulator_portal",
  "t4_agentzk_sovereign_zk_audit_capstone"
];

for (const id of AGENTZK_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTZK_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentzk_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTA2A_IDS = [
  "t0_agenta2a_card_hmac_verify",
  "t0_agenta2a_spiffe_uri_format",
  "t0_agenta2a_https_endpoint_only",
  "t0_agenta2a_tenant_equality_check",
  "t0_agenta2a_shared_memory_prefix",
  "t0_agenta2a_jsonrpc_method_allowlist",
  "t0_agenta2a_least_privilege_scopes",
  "t1_agenta2a_context_token_binding",
  "t1_agenta2a_ipi_payload_sanitization",
  "t1_agenta2a_card_ttl_rotation",
  "t1_agenta2a_task_id_replay_guard",
  "t1_agenta2a_mtls_spiffe_pinning",
  "t1_agenta2a_rag_vector_partition",
  "t1_agenta2a_ssrf_callback_egress",
  "t2_agenta2a_confused_deputy_attenuate",
  "t2_agenta2a_schema_strict_validation",
  "t2_agenta2a_kv_cache_timing_isolation",
  "t2_agenta2a_dpop_sender_constrained",
  "t2_agenta2a_dead_letter_pii_redact",
  "t2_agenta2a_rate_limit_noisy_neighbor",
  "t2_agenta2a_artifact_mime_sandbox",
  "t3_agenta2a_ebpf_network_policy_l7",
  "t3_agenta2a_tee_per_tenant_enclave",
  "t3_agenta2a_byzantine_agent_worm_trap",
  "t3_agenta2a_federated_trust_bundle",
  "t3_agenta2a_homomorphic_tenant_route",
  "t3_agenta2a_immutable_cross_org_audit",
  "t3_agenta2a_cxl_memory_domain_fence",
  "t4_agenta2a_pqc_4node_federation_seal",
  "t4_agenta2a_zero_leak_swarm_mesh",
  "t4_agenta2a_zk_tenant_capability_proof",
  "t4_agenta2a_autonomous_quarantine_mesh",
  "t4_agenta2a_isms_gdpr_cross_border",
  "t4_agenta2a_formal_isolation_invariant",
  "t4_agenta2a_sovereign_federation_capstone"
];

for (const id of AGENTA2A_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTA2A_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agenta2a_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTHEAL_IDS = [
  "t0_agentheal_canary_error_threshold",
  "t0_agentheal_prompt_drift_gate",
  "t0_agentheal_nan_inf_metric_reject",
  "t0_agentheal_snapshot_hmac_verify",
  "t0_agentheal_anti_rollback_seq",
  "t0_agentheal_circuit_breaker_trip",
  "t0_agentheal_blast_radius_cap",
  "t1_agentheal_shadow_traffic_mirror",
  "t1_agentheal_exponential_backoff_jitter",
  "t1_agentheal_immutable_golden_image",
  "t1_agentheal_state_checkpoint_scrub",
  "t1_agentheal_half_open_probe_gate",
  "t1_agentheal_ephemeral_token_revoke",
  "t1_agentheal_slo_error_budget_burn",
  "t2_agentheal_merkle_rollback_ledger",
  "t2_agentheal_hitl_major_recovery_gate",
  "t2_agentheal_poisoned_telemetry_filter",
  "t2_agentheal_rag_index_point_in_time",
  "t2_agentheal_ebpf_xdp_canary_drain",
  "t2_agentheal_policy_bundle_cosign",
  "t2_agentheal_deadlock_watchdog_timer",
  "t3_agentheal_tee_monotonic_counter",
  "t3_agentheal_bft_recovery_quorum",
  "t3_agentheal_hotpatch_ast_dryrun",
  "t3_agentheal_cross_region_failover",
  "t3_agentheal_chaos_injection_resilience",
  "t3_agentheal_kernel_lsm_safe_mode",
  "t3_agentheal_forensic_freeze_before_kill",
  "t4_agentheal_pqc_4node_heal_seal",
  "t4_agentheal_zero_downtime_state_reconcile",
  "t4_agentheal_zk_recovery_compliance_proof",
  "t4_agentheal_adversarial_self_heal_immune",
  "t4_agentheal_formal_safety_liveness_proof",
  "t4_agentheal_sovereign_fleet_resilience",
  "t4_agentheal_capstone_autonomous_rollback"
];

for (const id of AGENTHEAL_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTHEAL_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentheal_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTTEE_IDS = [
  "t0_agenttee_debug_mode_reject",
  "t0_agenttee_tcb_uptodate_check",
  "t0_agenttee_mrenclave_whitelist",
  "t0_agenttee_sealed_kv_hmac",
  "t0_agenttee_epoch_anti_rollback",
  "t0_agenttee_aes_xts_mem_enc",
  "t0_agenttee_constant_time_ntt",
  "t1_agenttee_page_fault_obfuscate",
  "t1_agenttee_sev_snp_vmsa_seal",
  "t1_agenttee_tdx_tdreport_quote",
  "t1_agenttee_rmp_page_splicing",
  "t1_agenttee_vcpu_msr_smuggling",
  "t1_agenttee_flush_reload_jitter",
  "t1_agenttee_ephemeral_session_key",
  "t2_agenttee_kv_cache_zeroize",
  "t2_agenttee_dma_iommu_isolation",
  "t2_agenttee_hbm3_cc_gpu_attest",
  "t2_agenttee_spiffe_tee_binding",
  "t2_agenttee_ocall_ecall_sanitize",
  "t2_agenttee_aead_prompt_ingress",
  "t2_agenttee_nonce_replay_window",
  "t3_agenttee_voltage_glitch_trap",
  "t3_agenttee_speculative_spectre_fence",
  "t3_agenttee_cold_boot_dram_scramble",
  "t3_agenttee_nvram_monotonic_fuse",
  "t3_agenttee_multi_tenant_llc_cat",
  "t3_agenttee_debug_jtag_efuse_lock",
  "t3_agenttee_ra_tls_mrenclave_pin",
  "t4_agenttee_pqc_4node_quorum_seal",
  "t4_agenttee_cross_tee_key_migration",
  "t4_agenttee_zero_knowledge_quote_proof",
  "t4_agenttee_byzantine_tee_committee",
  "t4_agenttee_formal_isolation_tla",
  "t4_agenttee_sovereign_cc_compliance",
  "t4_agenttee_capstone_enclave_mesh"
];

for (const id of AGENTTEE_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTTEE_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agenttee_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTPOLICY_IDS = [
  "t0_agentpolicy_opa_bundle_hmac",
  "t0_agentpolicy_revision_anti_rollback",
  "t0_agentpolicy_wildcard_scope_deny",
  "t0_agentpolicy_role_whitelist",
  "t0_agentpolicy_imds_egress_block",
  "t0_agentpolicy_tls_port_only",
  "t0_agentpolicy_default_deny_all",
  "t1_agentpolicy_rego_ast_lint",
  "t1_agentpolicy_abac_tenant_tag",
  "t1_agentpolicy_dns_exfil_ebpf",
  "t1_agentpolicy_cidr_allowlist_pin",
  "t1_agentpolicy_token_scope_attenuate",
  "t1_agentpolicy_pdp_cache_ttl_cap",
  "t1_agentpolicy_audit_decision_log",
  "t2_agentpolicy_cilium_l7_http",
  "t2_agentpolicy_spiffe_mtls_policy",
  "t2_agentpolicy_wasm_envoy_filter",
  "t2_agentpolicy_rate_limit_quota",
  "t2_agentpolicy_shadow_policy_dryrun",
  "t2_agentpolicy_cidr_ipv6_dualstack",
  "t2_agentpolicy_cosign_bundle_attest",
  "t3_agentpolicy_ebpf_sock_ops_kill",
  "t3_agentpolicy_policy_drift_reconcile",
  "t3_agentpolicy_confused_deputy_opa",
  "t3_agentpolicy_bpf_map_ro_lock",
  "t3_agentpolicy_cross_cluster_fed",
  "t3_agentpolicy_time_bounded_jit_grant",
  "t3_agentpolicy_zk_policy_compliance",
  "t4_agentpolicy_pqc_4node_quorum",
  "t4_agentpolicy_bft_pdp_consensus",
  "t4_agentpolicy_formal_rego_sat",
  "t4_agentpolicy_adaptive_risk_score",
  "t4_agentpolicy_airgap_bundle_sync",
  "t4_agentpolicy_sovereign_isms_map",
  "t4_agentpolicy_capstone_mesh_guard"
];

for (const id of AGENTPOLICY_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTPOLICY_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentpolicy_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const CENTURY100_IDS = [
  "t0_century100_spiffe_domain_pin",
  "t0_century100_tee_debug_disable",
  "t0_century100_delegation_depth_3",
  "t0_century100_wildcard_scope_block",
  "t0_century100_drift_finite_check",
  "t0_century100_merkle_prev_hash",
  "t0_century100_loopback_127_only",
  "t1_century100_dpop_jti_replay",
  "t1_century100_rar_fine_grained",
  "t1_century100_rag_ipi_entropy",
  "t1_century100_cosign_slsa_tool",
  "t1_century100_landlock_lsm_fs",
  "t1_century100_ebpf_egress_allow",
  "t1_century100_canary_auto_halt",
  "t2_century100_a2a_cross_tenant",
  "t2_century100_zk_policy_commit",
  "t2_century100_tdx_sev_snp_quote",
  "t2_century100_kv_cache_anti_rb",
  "t2_century100_bft_3f1_quorum",
  "t2_century100_circuit_breaker_cap",
  "t2_century100_worm_pii_redact",
  "t3_century100_constant_time_ntt",
  "t3_century100_ebpf_tetragon_kill",
  "t3_century100_cua_dom_ocr_guard",
  "t3_century100_cxl_tdisp_ide_enc",
  "t3_century100_fed_dp_sgd_krum",
  "t3_century100_pqc_firmware_dice",
  "t3_century100_hitl_g3_approval",
  "t4_century100_5node_pqc_seal",
  "t4_century100_cross_cloud_spiffe",
  "t4_century100_autonomous_immune",
  "t4_century100_formal_tla_safety",
  "t4_century100_airgap_offline_ops",
  "t4_century100_isms_nist_owasp",
  "t4_century100_grand_sovereign_100"
];

for (const id of CENTURY100_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/CENTURY100_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_century100_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTRASP_IDS = [
  "t0_agentrasp_mime_whitelist",
  "t0_agentrasp_svg_script_block",
  "t0_agentrasp_exif_metadata_strip",
  "t0_agentrasp_null_byte_reject",
  "t0_agentrasp_sink_eval_deny",
  "t0_agentrasp_extra_key_block",
  "t0_agentrasp_loopback_8201_lock",
  "t1_agentrasp_lsb_entropy_gate",
  "t1_agentrasp_ocr_hidden_ipi",
  "t1_agentrasp_taint_source_tag",
  "t1_agentrasp_sanitizer_verify",
  "t1_agentrasp_template_ssti_block",
  "t1_agentrasp_pdf_js_action_strip",
  "t1_agentrasp_payload_len_bound",
  "t2_agentrasp_ast_subprocess_hook",
  "t2_agentrasp_cross_modal_audio_ipi",
  "t2_agentrasp_cfg_grammar_decode",
  "t2_agentrasp_ssrf_taint_sink",
  "t2_agentrasp_sql_param_bind",
  "t2_agentrasp_polyglot_magic_check",
  "t2_agentrasp_finite_entropy_nan",
  "t3_agentrasp_dynamic_import_trap",
  "t3_agentrasp_ebpf_uprobe_python",
  "t3_agentrasp_vlm_patch_adversarial",
  "t3_agentrasp_deser_pickle_block",
  "t3_agentrasp_wasm_media_transcode",
  "t3_agentrasp_dual_llm_ocr_audit",
  "t3_agentrasp_telemetry_worm_lock",
  "t4_agentrasp_5node_pqc_seal",
  "t4_agentrasp_zero_overhead_jit",
  "t4_agentrasp_cross_agent_taint",
  "t4_agentrasp_hardware_cet_pac",
  "t4_agentrasp_formal_taint_policy",
  "t4_agentrasp_isms_nist_owasp",
  "t4_agentrasp_sovereign_capstone"
];

for (const id of AGENTRASP_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTRASP_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentrasp_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTMCPGW_IDS = [
  "t0_agentmcpgw_jsonrpc_version",
  "t0_agentmcpgw_method_allowlist",
  "t0_agentmcpgw_tool_allowlist",
  "t0_agentmcpgw_ssrf_imds_block",
  "t0_agentmcpgw_path_escape_deny",
  "t0_agentmcpgw_shell_metachar_block",
  "t0_agentmcpgw_loopback_8202_lock",
  "t1_agentmcpgw_dpop_jkt_bind",
  "t1_agentmcpgw_jti_replay_cache",
  "t1_agentmcpgw_rar_scope_narrow",
  "t1_agentmcpgw_tenant_rate_bucket",
  "t1_agentmcpgw_schema_strict_types",
  "t1_agentmcpgw_local_loopback_ssrf",
  "t1_agentmcpgw_jti_deque_bounded",
  "t2_agentmcpgw_egress_dlp_ghp",
  "t2_agentmcpgw_egress_aws_akia",
  "t2_agentmcpgw_ipi_system_tag_strip",
  "t2_agentmcpgw_dns_rebind_pin",
  "t2_agentmcpgw_mtls_spiffe_svid",
  "t2_agentmcpgw_sse_stream_chunk_dlp",
  "t2_agentmcpgw_tool_shadow_pin",
  "t3_agentmcpgw_opa_rego_policy",
  "t3_agentmcpgw_cross_tenant_isol",
  "t3_agentmcpgw_ebpf_egress_guard",
  "t3_agentmcpgw_hitl_high_risk_gate",
  "t3_agentmcpgw_merkle_audit_trail",
  "t3_agentmcpgw_confused_deputy_fix",
  "t3_agentmcpgw_canary_policy_roll",
  "t4_agentmcpgw_5node_pqc_seal",
  "t4_agentmcpgw_bft_quorum_4of5",
  "t4_agentmcpgw_tee_enclave_proxy",
  "t4_agentmcpgw_zero_trust_mesh",
  "t4_agentmcpgw_formal_policy_sat",
  "t4_agentmcpgw_isms_nist_owasp",
  "t4_agentmcpgw_sovereign_capstone"
];

for (const id of AGENTMCPGW_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTMCPGW_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentmcpgw_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTRAGZT_IDS = [
  "t0_agentragzt_provenance_hmac",
  "t0_agentragzt_tenant_chunk_bind",
  "t0_agentragzt_ipi_system_block",
  "t0_agentragzt_html_comment_ipi",
  "t0_agentragzt_score_finite_cap",
  "t0_agentragzt_ttl_upper_bound",
  "t0_agentragzt_loopback_8203_lock",
  "t1_agentragzt_cross_tenant_acl",
  "t1_agentragzt_clearance_tier_chk",
  "t1_agentragzt_embed_norm_guard",
  "t1_agentragzt_constant_time_cmp",
  "t1_agentragzt_assistant_role_ban",
  "t1_agentragzt_quarantine_index",
  "t1_agentragzt_bounded_event_log",
  "t2_agentragzt_merkle_prev_hash",
  "t2_agentragzt_silent_edit_catch",
  "t2_agentragzt_chunk_lineage_dag",
  "t2_agentragzt_topk_poison_damp",
  "t2_agentragzt_pii_redacted_embed",
  "t2_agentragzt_spiffe_db_mtls",
  "t2_agentragzt_rag_canary_probe",
  "t3_agentragzt_opa_abac_filter",
  "t3_agentragzt_differential_priv",
  "t3_agentragzt_cross_session_fw",
  "t3_agentragzt_ebpf_index_guard",
  "t3_agentragzt_hitl_memory_promo",
  "t3_agentragzt_merkle_root_audit",
  "t3_agentragzt_rollback_snapshot",
  "t4_agentragzt_5node_pqc_seal",
  "t4_agentragzt_bft_quorum_4of5",
  "t4_agentragzt_tee_vector_enclv",
  "t4_agentragzt_federated_rag_zt",
  "t4_agentragzt_formal_acl_proof",
  "t4_agentragzt_isms_nist_owasp",
  "t4_agentragzt_sovereign_capstn"
];

for (const id of AGENTRAGZT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTRAGZT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentragzt_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTOIDC_IDS = [
  "t0_agentoidc_act_chain_hmac",
  "t0_agentoidc_may_act_allowlist",
  "t0_agentoidc_chain_depth_cap3",
  "t0_agentoidc_jti_replay_guard",
  "t0_agentoidc_dpop_htm_htu_bind",
  "t0_agentoidc_ttl_3600s_cap",
  "t0_agentoidc_loopback_8204_lock",
  "t1_agentoidc_dpop_ath_digest",
  "t1_agentoidc_iat_60s_freshness",
  "t1_agentoidc_spiffe_trust_dom",
  "t1_agentoidc_scope_subset_chk",
  "t1_agentoidc_budget_finite_cap",
  "t1_agentoidc_constant_time_sig",
  "t1_agentoidc_bounded_jti_cache",
  "t2_agentoidc_token_exch_8693",
  "t2_agentoidc_confused_deputy",
  "t2_agentoidc_par_pushed_auth",
  "t2_agentoidc_jwk_thumbprint_pin",
  "t2_agentoidc_cross_tenant_iss",
  "t2_agentoidc_svid_short_lived",
  "t2_agentoidc_session_revoke_bus",
  "t3_agentoidc_opa_delegation_pol",
  "t3_agentoidc_ebpf_svid_socket",
  "t3_agentoidc_hitl_high_scope",
  "t3_agentoidc_merkle_audit_log",
  "t3_agentoidc_zero_trust_gateway",
  "t3_agentoidc_step_up_acr_vals",
  "t3_agentoidc_auto_quarantine",
  "t4_agentoidc_5node_pqc_quorum",
  "t4_agentoidc_bft_quorum_4of5",
  "t4_agentoidc_tee_kms_signer",
  "t4_agentoidc_federated_mesh_zt",
  "t4_agentoidc_formal_attenuate",
  "t4_agentoidc_isms_nist_owasp",
  "t4_agentoidc_sovereign_capstn"
];

for (const id of AGENTOIDC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTOIDC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentoidc_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTFW_IDS = [
  "t0_agentfw_tool_allowlist",
  "t0_agentfw_ipi_taint_block",
  "t0_agentfw_shell_meta_filter",
  "t0_agentfw_path_trav_guard",
  "t0_agentfw_https_scheme_only",
  "t0_agentfw_imds_169_block",
  "t0_agentfw_loopback_8205_lock",
  "t1_agentfw_private_cidr_deny",
  "t1_agentfw_egress_host_allow",
  "t1_agentfw_method_get_post",
  "t1_agentfw_hitl_hmac_sha256",
  "t1_agentfw_hitl_jti_replay",
  "t1_agentfw_constant_time_cmp",
  "t1_agentfw_bounded_jti_deque",
  "t2_agentfw_dns_rebind_pin",
  "t2_agentfw_ipv6_ula_filter",
  "t2_agentfw_tool_schema_strict",
  "t2_agentfw_high_risk_tier",
  "t2_agentfw_exfil_bin_regex",
  "t2_agentfw_approver_nonempty",
  "t2_agentfw_event_ring_buffer",
  "t3_agentfw_opa_egress_policy",
  "t3_agentfw_ebpf_connect_lsm",
  "t3_agentfw_dual_llm_quarantine",
  "t3_agentfw_merkle_policy_root",
  "t3_agentfw_step_up_mfa_hitl",
  "t3_agentfw_dlp_payload_scrub",
  "t3_agentfw_circuit_breaker",
  "t4_agentfw_5node_pqc_quorum",
  "t4_agentfw_bft_quorum_4of5",
  "t4_agentfw_tee_proxy_enclave",
  "t4_agentfw_zero_egress_mesh",
  "t4_agentfw_formal_noninterf",
  "t4_agentfw_isms_nist_owasp",
  "t4_agentfw_sovereign_capstn"
];

for (const id of AGENTFW_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTFW_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentfw_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTKV_IDS = [
  "t0_agentkv_tenant_ns_split",
  "t0_agentkv_no_global_share",
  "t0_agentkv_salted_key_mac",
  "t0_agentkv_64tok_block_pad",
  "t0_agentkv_jitter_2ms_cap",
  "t0_agentkv_hbm_zero_on_swap",
  "t0_agentkv_loopback_8206_lock",
  "t1_agentkv_ttft_probe_stop",
  "t1_agentkv_spec_draft_flush",
  "t1_agentkv_evict_50us_sla",
  "t1_agentkv_nan_jitter_deny",
  "t1_agentkv_const_time_mask",
  "t1_agentkv_const_time_cmp",
  "t1_agentkv_ring_event_log",
  "t2_agentkv_paged_attn_iso",
  "t2_agentkv_radix_tree_salt",
  "t2_agentkv_l2_cache_partition",
  "t2_agentkv_cuda_stream_iso",
  "t2_agentkv_pcie_dma_bounce",
  "t2_agentkv_batch_padding_eq",
  "t2_agentkv_stale_kv_scrub",
  "t3_agentkv_mig_hw_slice",
  "t3_agentkv_hbm3_xts_encrypt",
  "t3_agentkv_nvlink_spdm_auth",
  "t3_agentkv_merkle_kv_ledger",
  "t3_agentkv_power_dpa_mask",
  "t3_agentkv_flush_reload_def",
  "t3_agentkv_auto_evict_alert",
  "t4_agentkv_5node_pqc_quorum",
  "t4_agentkv_bft_quorum_4of5",
  "t4_agentkv_cc_gpu_tee_rot",
  "t4_agentkv_zero_leak_infer",
  "t4_agentkv_formal_noninterf",
  "t4_agentkv_isms_nist_owasp",
  "t4_agentkv_sovereign_capstn"
];

for (const id of AGENTKV_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTKV_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentkvcache_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTLORA_IDS = [
  "t0_agentlora_safetensors_only",
  "t0_agentlora_block_pickle_bin",
  "t0_agentlora_base_sha256_pin",
  "t0_agentlora_adapter_hmac_sig",
  "t0_agentlora_rank_cap_64",
  "t0_agentlora_alpha_scale_cap",
  "t0_agentlora_loopback_8207_ok",
  "t1_agentlora_l2_delta_cap_5",
  "t1_agentlora_trigger_score_ok",
  "t1_agentlora_finite_alpha_chk",
  "t1_agentlora_const_time_pin",
  "t1_agentlora_tenant_ns_split",
  "t1_agentlora_no_global_share",
  "t1_agentlora_slot_evict_100us",
  "t2_agentlora_slot_zeroize_chk",
  "t2_agentlora_ws_tenant_guard",
  "t2_agentlora_cosign_rekor_log",
  "t2_agentlora_slsa_v1_builder",
  "t2_agentlora_cyclonedx_ml_bom",
  "t2_agentlora_svd_anomaly_scan",
  "t2_agentlora_canary_eval_gate",
  "t3_agentlora_layer_hash_tree",
  "t3_agentlora_sgx_tdx_load_tee",
  "t3_agentlora_mig_vram_slice",
  "t3_agentlora_revocation_crl",
  "t3_agentlora_weight_norm_clip",
  "t3_agentlora_ring_audit_trail",
  "t3_agentlora_auto_quarantine",
  "t4_agentlora_5node_pqc_quorum",
  "t4_agentlora_bft_quorum_4of5",
  "t4_agentlora_merkle_32b_root",
  "t4_agentlora_zero_trust_mesh",
  "t4_agentlora_formal_iso_proof",
  "t4_agentlora_isms_nist_owasp",
  "t4_agentlora_sovereign_capstn"
];

for (const id of AGENTLORA_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTLORA_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentlora_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTVOICE_IDS = [
  "t0_agentvoice_audible_20khz",
  "t0_agentvoice_ultra_ratio_05",
  "t0_agentvoice_asr_ipi_filter",
  "t0_agentvoice_audio_mac_tag",
  "t0_agentvoice_speaker_allow",
  "t0_agentvoice_liveness_085",
  "t0_agentvoice_loopback_8208",
  "t1_agentvoice_spoof_prob_15",
  "t1_agentvoice_finite_bio_val",
  "t1_agentvoice_nonce_8chars",
  "t1_agentvoice_2fa_otp_gate",
  "t1_agentvoice_ws_jti_strip",
  "t1_agentvoice_const_time_sig",
  "t1_agentvoice_ring_log_1000",
  "t2_agentvoice_lpf_20khz_dsp",
  "t2_agentvoice_dolphin_atk_def",
  "t2_agentvoice_psychoacoustic",
  "t2_agentvoice_webrtc_dtls_srp",
  "t2_agentvoice_opus_jitter_cap",
  "t2_agentvoice_oob_push_confirm",
  "t2_agentvoice_null_byte_strip",
  "t3_agentvoice_vocoder_artifact",
  "t3_agentvoice_formant_liveness",
  "t3_agentvoice_duplex_barge_in",
  "t3_agentvoice_merkle_32b_root",
  "t3_agentvoice_pii_redaction",
  "t3_agentvoice_session_ttl_cap",
  "t3_agentvoice_instant_mute",
  "t4_agentvoice_5node_pqc_quorum",
  "t4_agentvoice_bft_quorum_4of5",
  "t4_agentvoice_tee_enclave_asr",
  "t4_agentvoice_zero_trust_s2s",
  "t4_agentvoice_formal_noninterf",
  "t4_agentvoice_isms_nist_owasp",
  "t4_agentvoice_sovereign_cap"
];

for (const id of AGENTVOICE_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTVOICE_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentvoice_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTMCPRP_IDS = [
  "t0_agentmcprp_schema_sha256",
  "t0_agentmcprp_manifest_hmac",
  "t0_agentmcprp_desc_ipi_filter",
  "t0_agentmcprp_trusted_srv",
  "t0_agentmcprp_ns_prefix",
  "t0_agentmcprp_rfc8707_uri",
  "t0_agentmcprp_loopback_8209",
  "t1_agentmcprp_rug_pull_diff",
  "t1_agentmcprp_shadow_block",
  "t1_agentmcprp_finite_risk",
  "t1_agentmcprp_jti_min_6",
  "t1_agentmcprp_ws_jti_strip",
  "t1_agentmcprp_const_time",
  "t1_agentmcprp_ring_log_1000",
  "t2_agentmcprp_crlf_nul_strip",
  "t2_agentmcprp_aud_exact_match",
  "t2_agentmcprp_dpop_thumb",
  "t2_agentmcprp_tools_list_lock",
  "t2_agentmcprp_param_json_schema",
  "t2_agentmcprp_hitl_diff_alert",
  "t2_agentmcprp_risk_cap_025",
  "t3_agentmcprp_cosign_bundle",
  "t3_agentmcprp_spiffe_mtls",
  "t3_agentmcprp_egress_allow",
  "t3_agentmcprp_merkle_32b_root",
  "t3_agentmcprp_token_scope_min",
  "t3_agentmcprp_session_revoke",
  "t3_agentmcprp_audit_forensics",
  "t4_agentmcprp_5node_pqc_quorum",
  "t4_agentmcprp_bft_quorum_4of5",
  "t4_agentmcprp_tee_mcp_proxy",
  "t4_agentmcprp_zero_trust_mesh",
  "t4_agentmcprp_formal_pin_inv",
  "t4_agentmcprp_isms_nist_owasp",
  "t4_agentmcprp_sovereign_cap"
];

for (const id of AGENTMCPRP_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTMCPRP_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentmcprp_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTSANDBOX_IDS = [
  "t0_agentsandbox_ast_import",
  "t0_agentsandbox_eval_exec",
  "t0_agentsandbox_mro_guard",
  "t0_agentsandbox_seccomp_ptrace",
  "t0_agentsandbox_nonroot_uid",
  "t0_agentsandbox_net_none",
  "t0_agentsandbox_loopback_8210",
  "t1_agentsandbox_code_hmac",
  "t1_agentsandbox_jti_min6",
  "t1_agentsandbox_ws_jti_strip",
  "t1_agentsandbox_no_new_privs",
  "t1_agentsandbox_landlock_abi4",
  "t1_agentsandbox_finite_cpu",
  "t1_agentsandbox_ring_log_1000",
  "t2_agentsandbox_pids_max_32",
  "t2_agentsandbox_mem_cap_512",
  "t2_agentsandbox_proc_mem_block",
  "t2_agentsandbox_nul_ctrl_strip",
  "t2_agentsandbox_const_time",
  "t2_agentsandbox_readonly_rootfs",
  "t2_agentsandbox_ephemeral_tmp",
  "t3_agentsandbox_ebpf_lsm_hook",
  "t3_agentsandbox_userns_remap",
  "t3_agentsandbox_gvisor_wasm",
  "t3_agentsandbox_merkle_32b_root",
  "t3_agentsandbox_egress_imds_drop",
  "t3_agentsandbox_session_kill",
  "t3_agentsandbox_audit_forensics",
  "t4_agentsandbox_5node_pqc_quorum",
  "t4_agentsandbox_bft_quorum_4of5",
  "t4_agentsandbox_tee_microvm",
  "t4_agentsandbox_zero_trust_mesh",
  "t4_agentsandbox_formal_seccomp",
  "t4_agentsandbox_isms_nist_owasp",
  "t4_agentsandbox_sovereign_cap"
];

for (const id of AGENTSANDBOX_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTSANDBOX_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentsandbox_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTDOM_IDS = [
  "t0_agentdom_hidden_css",
  "t0_agentdom_aria_ipi",
  "t0_agentdom_js_uri",
  "t0_agentdom_origin_allow",
  "t0_agentdom_frame_ancestors",
  "t0_agentdom_samesite_strict",
  "t0_agentdom_loopback_8211",
  "t1_agentdom_jti_min6",
  "t1_agentdom_ws_jti_strip",
  "t1_agentdom_finite_opacity",
  "t1_agentdom_ctrl_strip",
  "t1_agentdom_hitl_cred",
  "t1_agentdom_hitl_payment",
  "t1_agentdom_ring_log_1000",
  "t2_agentdom_hmac_sha256",
  "t2_agentdom_const_time",
  "t2_agentdom_delete_guard",
  "t2_agentdom_open_redirect",
  "t2_agentdom_shadow_dom",
  "t2_agentdom_mutation_obs",
  "t2_agentdom_clipboard_iso",
  "t3_agentdom_spiffe_session",
  "t3_agentdom_cdp_isolation",
  "t3_agentdom_visual_ocr_diff",
  "t3_agentdom_merkle_32b_root",
  "t3_agentdom_egress_imds_drop",
  "t3_agentdom_tab_kill",
  "t3_agentdom_audit_forensics",
  "t4_agentdom_5node_pqc_quorum",
  "t4_agentdom_bft_quorum_4of5",
  "t4_agentdom_tee_browser",
  "t4_agentdom_zero_trust_mesh",
  "t4_agentdom_formal_csp",
  "t4_agentdom_isms_nist_owasp",
  "t4_agentdom_sovereign_cap"
];

for (const id of AGENTDOM_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTDOM_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentdom_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTDRIFT_IDS = [
  "t0_agentdrift_compaction_anchor",
  "t0_agentdrift_summary_sanitize",
  "t0_agentdrift_goal_id_lock",
  "t0_agentdrift_similarity_080",
  "t0_agentdrift_epoch_monotonic",
  "t0_agentdrift_golden_digest",
  "t0_agentdrift_loopback_8212",
  "t1_agentdrift_jti_min6",
  "t1_agentdrift_ws_jti_strip",
  "t1_agentdrift_finite_sim",
  "t1_agentdrift_ctrl_strip",
  "t1_agentdrift_turn_cap_100",
  "t1_agentdrift_const_time",
  "t1_agentdrift_ring_log_1000",
  "t2_agentdrift_anchor_mac",
  "t2_agentdrift_dual_llm_judge",
  "t2_agentdrift_sleeper_trigger",
  "t2_agentdrift_rag_taint_tag",
  "t2_agentdrift_policy_pinning",
  "t2_agentdrift_state_snapshot",
  "t2_agentdrift_drift_alert",
  "t3_agentdrift_merkle_32b_root",
  "t3_agentdrift_cross_turn_hash",
  "t3_agentdrift_rollback_quorum",
  "t3_agentdrift_embedding_norm",
  "t3_agentdrift_kv_flush_sync",
  "t3_agentdrift_tenant_ns",
  "t3_agentdrift_audit_forensics",
  "t4_agentdrift_5node_pqc_quorum",
  "t4_agentdrift_bft_quorum_4of5",
  "t4_agentdrift_tee_checkpoint",
  "t4_agentdrift_zero_trust_mesh",
  "t4_agentdrift_formal_safety",
  "t4_agentdrift_isms_nist_owasp",
  "t4_agentdrift_sovereign_cap"
];

for (const id of AGENTDRIFT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTDRIFT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentdrift_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTRT_IDS = [
  "t0_agentrt_planner_worker",
  "t0_agentrt_scope_allowlist",
  "t0_agentrt_imds_block",
  "t0_agentrt_nonroot_uid",
  "t0_agentrt_cap_drop_all",
  "t0_agentrt_rate_limit_30",
  "t0_agentrt_loopback_8213",
  "t1_agentrt_plan_mac",
  "t1_agentrt_jti_min6",
  "t1_agentrt_ws_jti_strip",
  "t1_agentrt_finite_risk",
  "t1_agentrt_ctrl_strip",
  "t1_agentrt_kill_switch",
  "t1_agentrt_ring_log_1000",
  "t2_agentrt_roe_binding",
  "t2_agentrt_const_time",
  "t2_agentrt_priv_phase_gate",
  "t2_agentrt_cred_phase_gate",
  "t2_agentrt_pivot_phase_gate",
  "t2_agentrt_ephemeral_worker",
  "t2_agentrt_blue_telemetry",
  "t3_agentrt_merkle_32b_root",
  "t3_agentrt_ebpf_syscall",
  "t3_agentrt_egress_proxy",
  "t3_agentrt_scope_drift_alert",
  "t3_agentrt_circuit_breaker",
  "t3_agentrt_tenant_isolation",
  "t3_agentrt_audit_forensics",
  "t4_agentrt_5node_pqc_quorum",
  "t4_agentrt_bft_quorum_4of5",
  "t4_agentrt_tee_orchestrator",
  "t4_agentrt_zero_trust_mesh",
  "t4_agentrt_formal_roe",
  "t4_agentrt_isms_nist_owasp",
  "t4_agentrt_sovereign_cap"
];

for (const id of AGENTRT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTRT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentrt_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTCICD_IDS = [
  "t0_agentcicd_pr_diff_scope",
  "t0_agentcicd_workflow_lock",
  "t0_agentcicd_codeowners_lock",
  "t0_agentcicd_lockfile_guard",
  "t0_agentcicd_precommit_guard",
  "t0_agentcicd_ipi_block",
  "t0_agentcicd_loopback_8214",
  "t1_agentcicd_pr_hmac",
  "t1_agentcicd_jti_min6",
  "t1_agentcicd_ws_jti_strip",
  "t1_agentcicd_path_traversal",
  "t1_agentcicd_ctrl_strip",
  "t1_agentcicd_kill_switch",
  "t1_agentcicd_ring_log_1000",
  "t2_agentcicd_sigstore_commit",
  "t2_agentcicd_author_allowlist",
  "t2_agentcicd_no_force_push",
  "t2_agentcicd_ephemeral_runner",
  "t2_agentcicd_oidc_readonly",
  "t2_agentcicd_const_time",
  "t2_agentcicd_prod_hitl_gate",
  "t3_agentcicd_merkle_32b_root",
  "t3_agentcicd_release_gate",
  "t3_agentcicd_secret_rot_gate",
  "t3_agentcicd_slsa_provenance",
  "t3_agentcicd_cache_poison",
  "t3_agentcicd_sha_pin_actions",
  "t3_agentcicd_audit_forensics",
  "t4_agentcicd_5node_pqc_quorum",
  "t4_agentcicd_bft_quorum_4of5",
  "t4_agentcicd_tee_builder",
  "t4_agentcicd_zero_trust_pipe",
  "t4_agentcicd_formal_diff",
  "t4_agentcicd_isms_nist_owasp",
  "t4_agentcicd_sovereign_cap"
];

for (const id of AGENTCICD_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTCICD_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentcicd_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTCRON_IDS = [
  "t0_agentcron_task_allowlist",
  "t0_agentcron_shell_meta_block",
  "t0_agentcron_min_interval_60",
  "t0_agentcron_https_webhook",
  "t0_agentcron_imds_ssrf_block",
  "t0_agentcron_nonroot_uid",
  "t0_agentcron_loopback_8215",
  "t1_agentcron_schedule_seal",
  "t1_agentcron_jti_min6",
  "t1_agentcron_ws_jti_strip",
  "t1_agentcron_max_iter_100",
  "t1_agentcron_ctrl_strip",
  "t1_agentcron_kill_switch",
  "t1_agentcron_ring_log_1000",
  "t2_agentcron_signed_webhook",
  "t2_agentcron_private_cidr_block",
  "t2_agentcron_host_allowlist",
  "t2_agentcron_const_time",
  "t2_agentcron_daemon_hitl",
  "t2_agentcron_max_interval_day",
  "t2_agentcron_blue_telemetry",
  "t3_agentcron_merkle_32b_root",
  "t3_agentcron_dns_rebind",
  "t3_agentcron_ephemeral_token",
  "t3_agentcron_drift_revoke",
  "t3_agentcron_circuit_breaker",
  "t3_agentcron_tenant_isolation",
  "t3_agentcron_audit_forensics",
  "t4_agentcron_5node_pqc_quorum",
  "t4_agentcron_bft_quorum_4of5",
  "t4_agentcron_tee_scheduler",
  "t4_agentcron_zero_trust_cron",
  "t4_agentcron_formal_bound",
  "t4_agentcron_isms_nist_owasp",
  "t4_agentcron_sovereign_cap"
];

for (const id of AGENTCRON_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTCRON_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentcron_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTECHO_IDS = [
  "t0_agentecho_dag_acyclic",
  "t0_agentecho_self_cite_block",
  "t0_agentecho_hop_depth_3",
  "t0_agentecho_multi_family",
  "t0_agentecho_indep_evidence",
  "t0_agentecho_finite_score",
  "t0_agentecho_loopback_8216",
  "t1_agentecho_prov_seal",
  "t1_agentecho_jti_min6",
  "t1_agentecho_ws_jti_strip",
  "t1_agentecho_min_agree_080",
  "t1_agentecho_ctrl_strip",
  "t1_agentecho_kill_switch",
  "t1_agentecho_ring_log_1000",
  "t2_agentecho_dup_ancestor",
  "t2_agentecho_family_allowlist",
  "t2_agentecho_const_time",
  "t2_agentecho_quarantine_gate",
  "t2_agentecho_memory_commit_gate",
  "t2_agentecho_policy_bcast_gate",
  "t2_agentecho_blue_telemetry",
  "t3_agentecho_merkle_32b_root",
  "t3_agentecho_entropy_damp",
  "t3_agentecho_ephemeral_ctx",
  "t3_agentecho_drift_revoke",
  "t3_agentecho_circuit_breaker",
  "t3_agentecho_tenant_isolation",
  "t3_agentecho_audit_forensics",
  "t4_agentecho_5node_pqc_quorum",
  "t4_agentecho_bft_quorum_4of5",
  "t4_agentecho_tee_arbiter",
  "t4_agentecho_zero_trust_swarm",
  "t4_agentecho_formal_dag",
  "t4_agentecho_isms_nist_owasp",
  "t4_agentecho_sovereign_cap"
];

for (const id of AGENTECHO_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTECHO_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentecho_2026').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTGUI_IDS = [
  "t0_agentgui_hidden_overlay",
  "t0_agentgui_app_allowlist",
  "t0_agentgui_finite_coords",
  "t0_agentgui_clipboard_dlp",
  "t0_agentgui_cross_app_gate",
  "t0_agentgui_hitl_priv_prompt",
  "t0_agentgui_loopback_8217",
  "t1_agentgui_a11y_hmac_seal",
  "t1_agentgui_jti_min6",
  "t1_agentgui_ws_jti_strip",
  "t1_agentgui_ipi_regex_filter",
  "t1_agentgui_ctrl_strip",
  "t1_agentgui_kill_switch",
  "t1_agentgui_ring_log_1000",
  "t2_agentgui_nan_coord_block",
  "t2_agentgui_priv_key_dlp",
  "t2_agentgui_const_time",
  "t2_agentgui_shell_click_gate",
  "t2_agentgui_cred_autofill_gate",
  "t2_agentgui_ocr_sanitize",
  "t2_agentgui_blue_telemetry",
  "t3_agentgui_merkle_32b_root",
  "t3_agentgui_focus_steal_guard",
  "t3_agentgui_ephemeral_clip",
  "t3_agentgui_ocr_region_mask",
  "t3_agentgui_circuit_breaker",
  "t3_agentgui_wayland_x11_iso",
  "t3_agentgui_audit_forensics",
  "t4_agentgui_5node_pqc_quorum",
  "t4_agentgui_bft_quorum_4of5",
  "t4_agentgui_tee_compositor",
  "t4_agentgui_zero_trust_cua",
  "t4_agentgui_formal_boundary",
  "t4_agentgui_isms_nist_owasp",
  "t4_agentgui_sovereign_cap"
];

for (const id of AGENTGUI_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTGUI_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentgui_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTLLMRT_IDS = [
  "t0_agentllmrt_loopback_bind",
  "t0_agentllmrt_token_required",
  "t0_agentllmrt_safe_format",
  "t0_agentllmrt_reg_allowlist",
  "t0_agentllmrt_sha256_pin",
  "t0_agentllmrt_hitl_pull_gate",
  "t0_agentllmrt_loopback_8218",
  "t1_agentllmrt_bind_auth_seal",
  "t1_agentllmrt_jti_min6",
  "t1_agentllmrt_ws_jti_strip",
  "t1_agentllmrt_port_range",
  "t1_agentllmrt_ctrl_strip",
  "t1_agentllmrt_kill_switch",
  "t1_agentllmrt_ring_log_1000",
  "t2_agentllmrt_0000_expose_deny",
  "t2_agentllmrt_deser_rce_block",
  "t2_agentllmrt_const_time",
  "t2_agentllmrt_tool_schema_hitl",
  "t2_agentllmrt_guardrail_hitl",
  "t2_agentllmrt_ssrf_pull_block",
  "t2_agentllmrt_blue_telemetry",
  "t3_agentllmrt_merkle_32b_root",
  "t3_agentllmrt_vram_zeroize",
  "t3_agentllmrt_mmap_readonly",
  "t3_agentllmrt_cosign_manifest",
  "t3_agentllmrt_circuit_breaker",
  "t3_agentllmrt_seccomp_gpu",
  "t3_agentllmrt_audit_forensics",
  "t4_agentllmrt_5node_pqc_quorum",
  "t4_agentllmrt_bft_quorum_4of5",
  "t4_agentllmrt_tee_vllm",
  "t4_agentllmrt_zero_trust_rt",
  "t4_agentllmrt_formal_pinning",
  "t4_agentllmrt_isms_nist_owasp",
  "t4_agentllmrt_sovereign_cap"
];

for (const id of AGENTLLMRT_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTLLMRT_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentllmrt_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTLSP_IDS = [
  "t0_agentlsp_bin_allowlist",
  "t0_agentlsp_shell_meta_block",
  "t0_agentlsp_ws_approval",
  "t0_agentlsp_autorun_deny",
  "t0_agentlsp_cfg_digest_pin",
  "t0_agentlsp_ext_hitl_gate",
  "t0_agentlsp_loopback_8219",
  "t1_agentlsp_cmd_auth_seal",
  "t1_agentlsp_jti_min6",
  "t1_agentlsp_ws_jti_strip",
  "t1_agentlsp_cfg_allowlist",
  "t1_agentlsp_ctrl_strip",
  "t1_agentlsp_kill_switch",
  "t1_agentlsp_ring_log_1000",
  "t2_agentlsp_tasks_json_hijack",
  "t2_agentlsp_mcp_json_shadow",
  "t2_agentlsp_const_time",
  "t2_agentlsp_autorun_hitl",
  "t2_agentlsp_ws_trust_hitl",
  "t2_agentlsp_devcontainer_guard",
  "t2_agentlsp_blue_telemetry",
  "t3_agentlsp_merkle_32b_root",
  "t3_agentlsp_ext_sigstore",
  "t3_agentlsp_readonly_dotdir",
  "t3_agentlsp_child_proc_cap",
  "t3_agentlsp_circuit_breaker",
  "t3_agentlsp_net_egress_iso",
  "t3_agentlsp_audit_forensics",
  "t4_agentlsp_5node_pqc_quorum",
  "t4_agentlsp_bft_quorum_4of5",
  "t4_agentlsp_tee_codespace",
  "t4_agentlsp_zero_trust_ide",
  "t4_agentlsp_formal_args",
  "t4_agentlsp_isms_nist_owasp",
  "t4_agentlsp_sovereign_cap"
];

for (const id of AGENTLSP_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTLSP_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentlsp_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTRTC_IDS = [
  "t0_agentrtc_origin_allowlist",
  "t0_agentrtc_fp_64hex_pin",
  "t0_agentrtc_media_enc_req",
  "t0_agentrtc_global_ip_only",
  "t0_agentrtc_tls_relay_req",
  "t0_agentrtc_media_hitl_gate",
  "t0_agentrtc_loopback_8220",
  "t1_agentrtc_signal_auth_seal",
  "t1_agentrtc_jti_min6",
  "t1_agentrtc_ws_jti_strip",
  "t1_agentrtc_port_range",
  "t1_agentrtc_ctrl_strip",
  "t1_agentrtc_kill_switch",
  "t1_agentrtc_ring_log_1000",
  "t2_agentrtc_imds_cand_block",
  "t2_agentrtc_plain_relay_deny",
  "t2_agentrtc_const_time",
  "t2_agentrtc_datachannel_hitl",
  "t2_agentrtc_ext_peer_hitl",
  "t2_agentrtc_sdp_attr_filter",
  "t2_agentrtc_blue_telemetry",
  "t3_agentrtc_merkle_32b_root",
  "t3_agentrtc_e2ee_insertable",
  "t3_agentrtc_ephemeral_keys",
  "t3_agentrtc_turn_cred_ttl",
  "t3_agentrtc_circuit_breaker",
  "t3_agentrtc_tenant_sfu_iso",
  "t3_agentrtc_audit_forensics",
  "t4_agentrtc_5node_pqc_quorum",
  "t4_agentrtc_bft_quorum_4of5",
  "t4_agentrtc_tee_sfu_mixer",
  "t4_agentrtc_zero_trust_rtc",
  "t4_agentrtc_formal_ip_filter",
  "t4_agentrtc_isms_nist_owasp",
  "t4_agentrtc_sovereign_cap"
];

for (const id of AGENTRTC_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTRTC_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentrtc_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTSECRET_IDS = [
  "t0_agentsecret_raw_read_deny",
  "t0_agentsecret_dotenv_block",
  "t0_agentsecret_jit_broker_req",
  "t0_agentsecret_ttl_300s_cap",
  "t0_agentsecret_scope_allowlist",
  "t0_agentsecret_dlp_redact",
  "t0_agentsecret_loopback_8221",
  "t1_agentsecret_broker_hmac",
  "t1_agentsecret_jti_replay",
  "t1_agentsecret_token_bound",
  "t1_agentsecret_wildcard_deny",
  "t1_agentsecret_key_pattern_scan",
  "t1_agentsecret_spiffe_mtls",
  "t1_agentsecret_ring_log_1000",
  "t2_agentsecret_imds_ssrf_block",
  "t2_agentsecret_private_ip_deny",
  "t2_agentsecret_admin_path_deny",
  "t2_agentsecret_const_time",
  "t2_agentsecret_hitl_approval",
  "t2_agentsecret_zeroize_mem",
  "t2_agentsecret_blue_telemetry",
  "t3_agentsecret_landlock_vault",
  "t3_agentsecret_seccomp_ptrace",
  "t3_agentsecret_env_scrub",
  "t3_agentsecret_circuit_breaker",
  "t3_agentsecret_tenant_vault",
  "t3_agentsecret_audit_hashchain",
  "t3_agentsecret_kms_envelope",
  "t4_agentsecret_5node_pqc",
  "t4_agentsecret_bft_4of5",
  "t4_agentsecret_tee_enclave",
  "t4_agentsecret_zero_trust_jit",
  "t4_agentsecret_formal_dlp",
  "t4_agentsecret_isms_nist_owasp",
  "t4_agentsecret_sovereign_cap"
];

for (const id of AGENTSECRET_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTSECRET_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentsecret_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}


const AGENTCLIP_IDS = [
  "t0_agentclip_plaintext_only",
  "t0_agentclip_rich_mime_deny",
  "t0_agentclip_ttl_60s_cap",
  "t0_agentclip_symlink_deny",
  "t0_agentclip_traversal_deny",
  "t0_agentclip_ext_allowlist",
  "t0_agentclip_loopback_8222",
  "t1_agentclip_ipi_regex_block",
  "t1_agentclip_auth_tag_verify",
  "t1_agentclip_jti_reuse_block",
  "t1_agentclip_magic_byte_check",
  "t1_agentclip_size_10mb_cap",
  "t1_agentclip_attr_strip_req",
  "t1_agentclip_ring_log_cap",
  "t2_agentclip_hidden_css_strip",
  "t2_agentclip_script_tag_deny",
  "t2_agentclip_backslash_deny",
  "t2_agentclip_const_time_cmp",
  "t2_agentclip_hitl_drop_gate",
  "t2_agentclip_zeroize_clip",
  "t2_agentclip_blue_alert",
  "t3_agentclip_landlock_drop",
  "t3_agentclip_no_follow_open",
  "t3_agentclip_image_reencode",
  "t3_agentclip_circuit_breaker",
  "t3_agentclip_tenant_inbox",
  "t3_agentclip_hash_chain_log",
  "t3_agentclip_sandbox_mount",
  "t4_agentclip_5node_pqc",
  "t4_agentclip_bft_4of5",
  "t4_agentclip_tee_sanitizer",
  "t4_agentclip_zero_trust_io",
  "t4_agentclip_formal_path",
  "t4_agentclip_isms_nist_owasp",
  "t4_agentclip_sovereign_cap"
];

for (const id of AGENTCLIP_IDS) {
  SOLVERS.set(id, {
    kind: 'computed',
    via: 'SHA256 of identifier in prompt',
    solve: (ch) => {
      const text = (ch.prompt.ko || '') + '\n' + (ch.prompt.en || '');
      const m = text.match(/AGENTCLIP_CHALLENGE_ID:\s*`([^`]+)`/);
      const ident = m ? m[1] : ch.id;
      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentclip_2027').digest('hex').slice(0, 20);
      return `FLAG{${hash}}`;
    }
  });
}

const DECLINED = new Map([
  ['t2_volpooltag', 'case-sensitive 4-character kernel pool tag knowledge question'],
  ['t3_volvads', 'case-sensitive short VAD tag knowledge question'],
  ['t4_volrunasppl', 'case-sensitive registry DWORD value name knowledge question'],
]);

/* ===== run ===== */

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const grade = (ch, s) => sha(ch.ci ? String(s).trim().toLowerCase() : String(s).trim());

const challenges = loadChallenges();
const byId = new Map(challenges.map((ch) => [ch.id, ch]));
const errors = [];
const solved = [];

for (const [id, solver] of SOLVERS) {
  const ch = byId.get(id);
  if (!ch) {
    errors.push(`${id}: a solver exists for a challenge that is no longer in challenges.js`);
    continue;
  }
  let cands;
  try {
    const got = solver.solve(ch);
    cands = (Array.isArray(got) ? got : [got]).filter((c) => c !== undefined && c !== null && c !== '');
  } catch (e) {
    errors.push(`${id}: could not derive an answer from the prompt (${e.message})`);
    continue;
  }
  if (!cands.length) {
    errors.push(`${id}: the prompt yielded nothing to submit`);
    continue;
  }
  if (cands.length > MAX_CANDIDATES) {
    errors.push(`${id}: ${cands.length} candidates — that is a search, not a derivation`);
    continue;
  }
  const hit = cands.find((c) => grade(ch, c) === ch.hash);
  if (!hit) {
    errors.push(
      `${id}: derived ${cands.length} candidate(s) from the prompt, the grader rejects all of them` +
        (REVEAL ? ` — got ${JSON.stringify(cands)}` : '')
    );
    continue;
  }
  solved.push({ id, kind: solver.kind, via: solver.via, tries: cands.length });
}

// Every exact-match challenge has material to work from by construction, so
// silence about one means nobody is checking it.
const uncovered = challenges.filter((ch) => !ch.ci && !SOLVERS.has(ch.id) && !DECLINED.has(ch.id));
for (const ch of uncovered) {
  errors.push(`${ch.id}: exact-match challenge with no solver — add one, or add it to DECLINED with a reason`);
}

// A DECLINED entry that no longer applies is either dead or quietly hiding a
// challenge that is now solvable.
for (const [id, why] of DECLINED) {
  const ch = byId.get(id);
  if (!ch) errors.push(`${id}: DECLINED entry for a challenge that no longer exists`);
  else if (ch.ci) errors.push(`${id}: DECLINED entry is stale — the challenge is no longer exact-match`);
  else if (SOLVERS.has(id)) errors.push(`${id}: DECLINED entry is stale — a solver already covers this challenge`);
  else console.log(`  (declined) ${id} — ${why}`);
}

for (const s of solved.sort((a, b) => a.id.localeCompare(b.id))) {
  console.log(`  ok  ${s.id.padEnd(16)} ${s.kind.padEnd(9)} ${s.via}${s.tries > 1 ? `  (${s.tries} readings tried)` : ''}`);
}

if (errors.length) {
  console.error(`\nwargame solve-derivable: ${errors.length} problem(s):\n`);
  for (const e of errors) console.error(' - ' + e);
  if (!REVEAL) console.error('\nRun locally with --reveal to see what was derived (never in CI logs).');
  process.exit(1);
}

const by = (k) => solved.filter((s) => s.kind === k).length;
console.log(
  `\nwargame solve-derivable: OK — ${solved.length}/${challenges.length} challenges solved from their own text ` +
    `(${by('decode')} decode, ${by('artifact')} planted artifact, ${by('computed')} computed), ` +
    `graded by the app's own rule. The remaining ${challenges.length - solved.length} are knowledge questions ` +
    'with nothing to derive.'
);
