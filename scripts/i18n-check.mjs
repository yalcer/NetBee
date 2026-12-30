#!/usr/bin/env node
/**
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Y.A.C. (yalcer)
 * Project: NetBee OS (https://github.com/yalcer/NetBee)
 *
 * NetBee Hive i18n Extractor, Manifest Generator & CI Validator (Zero npm deps)
 *
 * Usage:
 *   node scripts/i18n-check.mjs                    # Strict CI validation
 *   node scripts/i18n-check.mjs --generate-en      # Sync canonical i18n/en.json from hive/
 *   node scripts/i18n-check.mjs --update-manifest  # Recompute SHA-256, bytes & coverage in i18n/manifest.json
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const HIVE_DIR = path.join(ROOT_DIR, 'hive');
const I18N_DIR = path.join(ROOT_DIR, 'i18n');

const MAX_PACK_BYTES = 512 * 1024;
const MAX_KEYS = 5000;
const MAX_KEY_LEN = 128;
const MAX_VAL_LEN = 1024;
const LANG_CODE_RE = /^[a-z]{2}(-[A-Z]{2})?$/;
const RTL_CODES = new Set(['ar', 'he', 'fa', 'ur', 'ps', 'sd', 'ug', 'yi', 'dv']);
const XSS_RE = /<\s*\/?\s*(script|iframe|object|embed|svg|math|style|link|meta)\b|javascript\s*:|on[a-z]+\s*=/i;
const PLACEHOLDER_RE = /\{([a-zA-Z0-9_]+)\}/g;

const args = new Set(process.argv.slice(2));
const GENERATE_EN = args.has('--generate-en');
const UPDATE_MANIFEST = args.has('--update-manifest');

function readOSVersion() {
  const cfgPath = path.join(HIVE_DIR, 'assets/js/core/config.js');
  const src = fs.readFileSync(cfgPath, 'utf8');
  const m = src.match(/version:\s*'([^']+)'/);
  return m ? m[1] : '0.5.0';
}

function decodeHtmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&rarr;/g, '→')
    .replace(/&larr;/g, '←')
    .replace(/&harr;/g, '↔')
    .replace(/&nbsp;/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function walkJsFiles(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkJsFiles(full));
    else if (ent.name.endsWith('.js')) out.push(full);
  }
  return out.sort();
}

/**
 * Extract data-i18n* keys and English fallback strings from hive/index.html.
 */
function extractFromHtml(htmlPath, map) {
  const html = fs.readFileSync(htmlPath, 'utf8');

  // 1. Element text: <tag ... data-i18n="key" ...>Text</tag>
  const textRe = /<([a-zA-Z0-9-]+)\b([^>]*\bdata-i18n="([^"]+)"[^>]*)>([\s\S]*?)<\/\1>/g;
  let m;
  while ((m = textRe.exec(html)) !== null) {
    const key = m[3].trim();
    const rawInner = m[4].replace(/<[^>]+>/g, '');
    const val = decodeHtmlEntities(rawInner);
    if (key && !map.has(key)) map.set(key, val);
  }

  // 2. Attribute bindings on any element tag
  const attrPairs = [
    ['data-i18n-placeholder', 'placeholder'],
    ['data-i18n-title', 'title'],
    ['data-i18n-aria-label', 'aria-label'],
    ['data-i18n-tooltip', 'data-tooltip']
  ];
  const tagRe = /<[a-zA-Z0-9-]+\b[^>]*\bdata-i18n-[a-z-]+=[^>]*>/g;
  while ((m = tagRe.exec(html)) !== null) {
    const tag = m[0];
    for (const [dataAttr, targetAttr] of attrPairs) {
      const kMatch = tag.match(new RegExp(`\\b${dataAttr}="([^"]+)"`));
      if (!kMatch) continue;
      const key = kMatch[1].trim();
      const vMatch = tag.match(new RegExp(`\\b${targetAttr}="([^"]*)"`));
      const val = vMatch ? decodeHtmlEntities(vMatch[1]) : '';
      if (key && !map.has(key)) map.set(key, val);
    }
  }
}

/**
 * Extract navigation group & item keys defined in config.js (consumed dynamically by router.js & shell.js).
 */
function extractFromNavConfig(map) {
  const cfgPath = path.join(HIVE_DIR, 'assets/js/core/config.js');
  const src = fs.readFileSync(cfgPath, 'utf8');
  const sandbox = {
    window: null,
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    CustomEvent: function () {}
  };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'config.js' });
  const nav = (sandbox.Hive && sandbox.Hive.config && sandbox.Hive.config.navigation) || [];
  for (const group of nav) {
    if (group && group.id && group.label) {
      const gk = `nav.group.${group.id}`;
      if (!map.has(gk)) map.set(gk, String(group.label));
    }
    for (const item of (group && group.items) || []) {
      if (!item || !item.id) continue;
      const ik = `nav.${item.id}`;
      if (item.label && !map.has(ik)) map.set(ik, String(item.label));
      const dk = `nav.desc.${item.id}`;
      if (item.description && !map.has(dk)) map.set(dk, String(item.description));
    }
  }
}

/**
 * Parse a JS string literal expression (handles single/double quotes, escapes, and `'a' + 'b'` concatenation).
 */
function parseJsStringExpr(expr) {
  const s = String(expr || '').trim();
  if (!s) return null;
  let i = 0;
  let out = '';
  let sawPart = false;

  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;
    if (sawPart) {
      if (s[i] !== '+') return null;
      i++;
      while (i < s.length && /\s/.test(s[i])) i++;
    }
    const q = s[i];
    if (q !== "'" && q !== '"') return null;
    i++;
    let part = '';
    let closed = false;
    while (i < s.length) {
      const ch = s[i++];
      if (ch === '\\') {
        if (i >= s.length) return null;
        const esc = s[i++];
        if (esc === 'n') part += '\n';
        else if (esc === 'r') part += '\r';
        else if (esc === 't') part += '\t';
        else if (esc === 'u') {
          const hex = s.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
          part += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          part += esc;
        }
      } else if (ch === q) {
        closed = true;
        break;
      } else {
        part += ch;
      }
    }
    if (!closed) return null;
    out += part;
    sawPart = true;
  }
  return sawPart ? out : null;
}

/**
 * Split balanced top-level arguments inside a call `(...)` while ignoring strings & comments.
 */
function extractCallArgs(src, openParenIdx) {
  const args = [];
  let depth = 0;
  let curStart = openParenIdx + 1;
  let inStr = null;
  let inLineComment = false;
  let inBlockComment = false;
  let escaped = false;

  for (let i = openParenIdx; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inStr) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      inStr = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0 && ch === ')') {
        args.push(src.slice(curStart, i).trim());
        return args;
      }
    } else if (ch === ',' && depth === 1) {
      args.push(src.slice(curStart, i).trim());
      curStart = i + 1;
    }
  }
  return null;
}

/**
 * Extract all static tr/tn/Hive.i18n.t/tHtml/tn calls from a JS file.
 */
function extractFromJs(jsPath, map, dynamicWarnings) {
  const rel = path.relative(ROOT_DIR, jsPath);
  if (rel === 'hive/assets/js/core/i18n.js') return;
  const src = fs.readFileSync(jsPath, 'utf8');

  // Match call sites: tr(, tn(, Hive.i18n.t(, Hive.i18n.tHtml(, Hive.i18n.tn(, _t(, _tAuth(
  const callRe = /(?:^|[^a-zA-Z0-9_$.])(Hive\.i18n\.(?:t|tHtml|tn)|tr|tn|_t|_tAuth)\s*\(/g;
  let m;
  while ((m = callRe.exec(src)) !== null) {
    const fnName = m[1];
    const openParen = m.index + m[0].length - 1;
    // Skip function declarations like `function tr(k, params, fb)`
    const prefix = src.slice(Math.max(0, m.index - 12), m.index + 2);
    if (/\bfunction\s*$/.test(prefix.trimEnd().replace(/[^a-zA-Z0-9_\s]/g, ''))) continue;

    const callArgs = extractCallArgs(src, openParen);
    if (!callArgs || callArgs.length < 2) continue;

    const key = parseJsStringExpr(callArgs[0]);
    if (!key) {
      // Allow known helper/wrapper definitions or dynamic nav keys already extracted from config.js
      if (
        callArgs[0] === 'k' ||
        callArgs[0] === '_k' ||
        callArgs[0] === 'mod.titleKey' ||
        callArgs[0] === 'mod.groupKey' ||
        callArgs[0].startsWith("'nav.")
      ) {
        continue;
      }
      const lineNo = src.slice(0, m.index).split('\n').length;
      dynamicWarnings.push(`${rel}:${lineNo}: non-literal key ${callArgs[0]} in ${fnName}(...)`);
      continue;
    }

    if (fnName === 'tn' || fnName === 'Hive.i18n.tn') {
      // tn(keyBase, count, params, fbOne, fbOther)
      const fbOne = parseJsStringExpr(callArgs[3]);
      const fbOther = parseJsStringExpr(callArgs[4]);
      if (fbOne !== null && !map.has(`${key}_one`)) map.set(`${key}_one`, fbOne);
      if (fbOther !== null && !map.has(`${key}_other`)) map.set(`${key}_other`, fbOther);
    } else {
      // t(key, fallback) or t(key, params, fallback)
      let fb = null;
      if (callArgs.length === 2) {
        fb = parseJsStringExpr(callArgs[1]);
      } else {
        fb = parseJsStringExpr(callArgs[2]);
        if (fb === null) fb = parseJsStringExpr(callArgs[1]);
      }
      if (fb !== null && !map.has(key)) {
        map.set(key, fb);
      }
    }
  }
}

function extractPlaceholders(str) {
  const vars = new Set();
  let m;
  PLACEHOLDER_RE.lastIndex = 0;
  while ((m = PLACEHOLDER_RE.exec(String(str || ''))) !== null) {
    vars.add(m[1]);
  }
  return [...vars].sort();
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function collectAllSourceKeys() {
  const keys = new Map();
  const dynamicWarnings = [];
  extractFromHtml(path.join(HIVE_DIR, 'index.html'), keys);
  extractFromNavConfig(keys);

  // Add router setup title/group keys referenced via mod.titleKey / mod.groupKey
  if (!keys.has('setup.route_title')) keys.set('setup.route_title', 'First-Boot Setup');
  if (!keys.has('setup.route_group')) keys.set('setup.route_group', 'Setup');

  for (const jsFile of walkJsFiles(path.join(HIVE_DIR, 'assets/js'))) {
    extractFromJs(jsFile, keys, dynamicWarnings);
  }
  return { keys, dynamicWarnings };
}

function sortObject(obj) {
  const out = {};
  for (const k of Object.keys(obj).sort()) {
    out[k] = obj[k];
  }
  return out;
}

function writeCanonicalEn(sourceKeys, osVersion) {
  fs.mkdirSync(I18N_DIR, { recursive: true });
  const enPath = path.join(I18N_DIR, 'en.json');
  const strings = {};
  for (const [k, v] of [...sourceKeys.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    strings[k] = v;
  }
  const payload = {
    _meta: {
      code: 'en',
      name: 'English',
      native_name: 'English',
      dir: 'ltr',
      version: `${osVersion}-r1`,
      schema_version: 1
    },
    strings
  };
  fs.writeFileSync(enPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  console.log(`[i18n] Wrote canonical ${path.relative(ROOT_DIR, enPath)} (${Object.keys(strings).length} keys)`);
}

function buildManifestObject(enStrings, osVersion) {
  const enKeys = Object.keys(enStrings);
  const totalKeys = enKeys.length;
  const languages = [];

  const files = fs.readdirSync(I18N_DIR).filter((f) => f.endsWith('.json') && f !== 'manifest.json' && f !== 'en.json').sort();
  for (const file of files) {
    const full = path.join(I18N_DIR, file);
    const rawBuf = fs.readFileSync(full);
    const pack = JSON.parse(rawBuf.toString('utf8'));
    const meta = pack._meta || {};
    const code = meta.code || file.replace(/\.json$/, '');
    const strings = pack.strings || {};

    let translated = 0;
    for (const k of enKeys) {
      if (typeof strings[k] === 'string' && strings[k].trim() !== '') {
        translated++;
      }
    }
    const coverage = totalKeys > 0 ? Math.floor((translated * 100) / totalKeys) : 0;

    languages.push({
      code,
      name: meta.name || code,
      native_name: meta.native_name || meta.name || code,
      dir: meta.dir || 'ltr',
      version: meta.version || `${osVersion}-r1`,
      min_os_version: meta.min_os_version || osVersion,
      translated_keys: translated,
      coverage,
      bytes: rawBuf.length,
      sha256: sha256Hex(rawBuf),
      file,
      authors: Array.isArray(meta.authors) && meta.authors.length ? meta.authors : ['yalcer']
    });
  }

  return {
    schema_version: 1,
    source_version: osVersion,
    total_keys: totalKeys,
    languages
  };
}

function main() {
  const osVersion = readOSVersion();
  const { keys: sourceKeys, dynamicWarnings } = collectAllSourceKeys();

  console.log(`[i18n] Extracted ${sourceKeys.size} unique keys from hive/ (OS ${osVersion})`);
  if (dynamicWarnings.length) {
    for (const w of dynamicWarnings) console.warn(`  [WARN] ${w}`);
  }

  if (GENERATE_EN) {
    writeCanonicalEn(sourceKeys, osVersion);
  }

  const enPath = path.join(I18N_DIR, 'en.json');
  if (!fs.existsSync(enPath)) {
    console.error('[FAIL] i18n/en.json does not exist. Run with --generate-en first.');
    process.exit(1);
  }

  const enPack = JSON.parse(fs.readFileSync(enPath, 'utf8'));
  const enStrings = enPack.strings || {};

  if (UPDATE_MANIFEST) {
    const manifest = buildManifestObject(enStrings, osVersion);
    const manPath = path.join(I18N_DIR, 'manifest.json');
    fs.writeFileSync(manPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    console.log(`[i18n] Updated ${path.relative(ROOT_DIR, manPath)} (${manifest.languages.length} language pack(s))`);
    if (GENERATE_EN || UPDATE_MANIFEST) {
      // Continue directly into strict verification to prove everything is green
    }
  }

  let errors = 0;
  let warnings = 0;
  function err(msg) {
    errors++;
    console.error(`  \x1b[31m[FAIL]\x1b[0m ${msg}`);
  }
  function warn(msg) {
    warnings++;
    console.warn(`  \x1b[33m[WARN]\x1b[0m ${msg}`);
  }
  function ok(msg) {
    console.log(`  \x1b[32m[PASS]\x1b[0m ${msg}`);
  }

  // 1. Verify en.json covers 100% of extracted source keys
  const missingInEn = [];
  for (const k of sourceKeys.keys()) {
    if (typeof enStrings[k] !== 'string') missingInEn.push(k);
  }
  if (missingInEn.length) {
    err(`i18n/en.json is missing ${missingInEn.length} key(s) from hive/: ${missingInEn.slice(0, 10).join(', ')}${missingInEn.length > 10 ? ' ...' : ''}`);
  } else {
    ok(`i18n/en.json covers all ${sourceKeys.size} extracted Hive keys`);
  }

  // 2. Validate every language pack JSON under i18n/
  const packFiles = fs.readdirSync(I18N_DIR).filter((f) => f.endsWith('.json') && f !== 'manifest.json').sort();
  const packChecksums = new Map();

  for (const file of packFiles) {
    const full = path.join(I18N_DIR, file);
    const rawBuf = fs.readFileSync(full);
    const codeFromFile = file.replace(/\.json$/, '');

    if (rawBuf.length > MAX_PACK_BYTES) {
      err(`${file}: size ${rawBuf.length} bytes exceeds 512 KiB limit`);
      continue;
    }

    let pack;
    try {
      pack = JSON.parse(rawBuf.toString('utf8'));
    } catch (e) {
      err(`${file}: invalid JSON — ${e.message}`);
      continue;
    }

    const meta = pack._meta || {};
    const strings = pack.strings;
    if (!LANG_CODE_RE.test(codeFromFile) || RTL_CODES.has(codeFromFile.split('-')[0])) {
      err(`${file}: invalid or unsupported RTL language code "${codeFromFile}"`);
    }
    if (meta.code !== codeFromFile) {
      err(`${file}: _meta.code "${meta.code}" does not match filename "${codeFromFile}"`);
    }
    if (meta.schema_version !== 1) {
      err(`${file}: _meta.schema_version must be 1 (got ${meta.schema_version})`);
    }
    if (meta.dir && meta.dir !== 'ltr') {
      err(`${file}: _meta.dir must be "ltr" (got "${meta.dir}")`);
    }
    if (!strings || typeof strings !== 'object' || Array.isArray(strings)) {
      err(`${file}: missing "strings" object`);
      continue;
    }

    const keys = Object.keys(strings);
    if (keys.length > MAX_KEYS) {
      err(`${file}: key count ${keys.length} exceeds ${MAX_KEYS} limit`);
    }

    let packErrors = 0;
    let longLabelWarnings = 0;
    for (const k of keys) {
      const v = strings[k];
      if (k.length === 0 || k.length > MAX_KEY_LEN) {
        err(`${file}: invalid key length for "${k}"`);
        packErrors++;
      }
      if (typeof v !== 'string') {
        err(`${file}: value for "${k}" must be a string`);
        packErrors++;
        continue;
      }
      if (v.length > MAX_VAL_LEN) {
        err(`${file}: value for "${k}" exceeds ${MAX_VAL_LEN} chars (${v.length})`);
        packErrors++;
      }
      if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(v)) {
        err(`${file}: control character detected in "${k}"`);
        packErrors++;
      }
      if (XSS_RE.test(v)) {
        err(`${file}: forbidden HTML/script pattern in "${k}": ${v.slice(0, 80)}`);
        packErrors++;
      }
      if (codeFromFile !== 'en' && typeof enStrings[k] === 'string') {
        const enVars = extractPlaceholders(enStrings[k]);
        const trVars = extractPlaceholders(v);
        if (JSON.stringify(enVars) !== JSON.stringify(trVars)) {
          err(`${file}: placeholder mismatch on "${k}" (en: ${enVars.join(',')} vs ${codeFromFile}: ${trVars.join(',')})`);
          packErrors++;
        }
        if (enStrings[k].length >= 4 && enStrings[k].length <= 24 && v.length > Math.ceil(enStrings[k].length * 2.6) + 4) {
          longLabelWarnings++;
        }
      }
    }

    if (longLabelWarnings > 0) {
      warn(`${file}: ${longLabelWarnings} short label(s) exceed 2.6x English length (review for button/tab wrapping)`);
    }

    if (packErrors === 0) {
      const translatedCount = Object.keys(enStrings).filter((k) => typeof strings[k] === 'string' && strings[k].trim() !== '').length;
      const pct = Object.keys(enStrings).length ? Math.floor((translatedCount * 100) / Object.keys(enStrings).length) : 0;
      ok(`${file}: valid LTR pack (${translatedCount}/${Object.keys(enStrings).length} keys, ${pct}% coverage, ${(rawBuf.length / 1024).toFixed(1)} KiB)`);
    }

    packChecksums.set(codeFromFile, {
      file,
      bytes: rawBuf.length,
      sha256: sha256Hex(rawBuf),
      version: meta.version || '',
      translated: Object.keys(enStrings).filter((k) => typeof strings[k] === 'string' && strings[k].trim() !== '').length
    });
  }

  // 3. Validate i18n/manifest.json freshness & integrity
  const manPath = path.join(I18N_DIR, 'manifest.json');
  if (!fs.existsSync(manPath)) {
    err('i18n/manifest.json is missing. Run with --update-manifest.');
  } else {
    try {
      const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
      if (man.schema_version !== 1) err(`manifest.json: schema_version must be 1`);
      if (man.total_keys !== Object.keys(enStrings).length) {
        err(`manifest.json: total_keys=${man.total_keys} != en.json count ${Object.keys(enStrings).length}`);
      }
      const listed = new Set();
      for (const entry of man.languages || []) {
        listed.add(entry.code);
        if (entry.dir !== 'ltr') err(`manifest.json: ${entry.code} dir must be "ltr"`);
        const info = packChecksums.get(entry.code);
        if (!info) {
          err(`manifest.json: references missing pack "${entry.code}"`);
          continue;
        }
        if (entry.sha256 !== info.sha256) {
          err(`manifest.json: SHA-256 mismatch for ${entry.code} (run --update-manifest)`);
        }
        if (entry.bytes !== info.bytes) {
          err(`manifest.json: bytes mismatch for ${entry.code} (${entry.bytes} != ${info.bytes})`);
        }
        if (entry.translated_keys !== info.translated) {
          err(`manifest.json: translated_keys mismatch for ${entry.code} (${entry.translated_keys} != ${info.translated})`);
        }
      }
      for (const code of packChecksums.keys()) {
        if (code !== 'en' && !listed.has(code)) {
          err(`manifest.json: pack "${code}.json" exists on disk but is missing from manifest.json`);
        }
      }
      if (errors === 0) {
        ok(`i18n/manifest.json verified (${(man.languages || []).length} downloadable LTR pack(s), SHA-256 fresh)`);
      }
    } catch (e) {
      err(`manifest.json: invalid JSON — ${e.message}`);
    }
  }

  console.log(`\n[i18n] Validation complete: ${errors} error(s), ${warnings} warning(s)`);
  process.exit(errors > 0 ? 1 : 0);
}

main();
