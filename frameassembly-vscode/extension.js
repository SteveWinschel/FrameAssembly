/**
 * @file FrameAssembly (.frasm) live WebAssembly linter, Quick Fix, Hover, Outline, Go-to-Definition,
 * and keyword Completion extension for VS Code. Runs read-only in memory across Desktop and Browser
 * Web Extension Hosts (`vscode.dev`, `github.dev`, Restricted Mode).
 */
'use strict';

const vscode = require('vscode');

/** @type {Promise<any> | null} */
let wasmInitPromise = null;
/** @type {any | null} */
let wasmApi = null;
/** @type { ReturnType<typeof buildLanguageIndex> | null } */
let cachedLangIndex = null;

/** Case-insensitive pattern matching compiler Quick Fix hints (`replace 'old' with 'new'`). */
const REPLACE_RE = /replace '([^']+)' with '([^']+)'/i;
/** Global variant used to remove Quick Fix instructions from cross-file importer diagnostics. */
const REPLACE_RE_GLOBAL = /replace '[^']+' with '[^']+'/gi;
/** Identifier pattern matching FrameAssembly keywords and hyphenated user identifiers. */
const WORD_RE = /[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*/;
/** Maximum number of virtual files loaded during a single editor validation pass. */
const MAX_VIRTUAL_PROJECT_FILES = 128;

/**
 * Formats an error value into a concise string for the Output channel.
 * @param {unknown} err
 * @returns {string}
 */
function formatError(err) {
  if (!err) return 'Unknown error';
  if (err instanceof Error) return err.stack || err.message || String(err);
  if (typeof err === 'object' && err !== null && 'message' in err) {
    return String(err.message);
  }
  return String(err);
}

/**
 * Normalizes a slash-delimited relative or workspace path by collapsing `.` and `..` segments.
 * Works identically on Desktop and browser Web Extension Hosts without Node's `path` module.
 * @param {string} rawPath
 * @returns {string}
 */
function normalizeSlashes(rawPath) {
  const parts = String(rawPath || '').replace(/\\/g, '/').split('/');
  const out = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') {
        out.pop();
      } else {
        out.push('..');
      }
    } else {
      out.push(part);
    }
  }
  return out.join('/');
}

/**
 * Splits a URI string into `{ prefix, path, suffix }` so relative import resolution preserves
 * scheme/authority (e.g. `file://`, `vscode-vfs://repo`) as well as query/fragment components.
 * @param {string} uriStr
 * @returns {{ prefix: string, path: string, suffix: string }}
 */
function splitUri(uriStr) {
  const str = String(uriStr || '');
  const hashIdx = str.indexOf('#');
  const queryIdx = str.indexOf('?');
  let suffixStart = str.length;
  if (queryIdx >= 0) suffixStart = Math.min(suffixStart, queryIdx);
  if (hashIdx >= 0) suffixStart = Math.min(suffixStart, hashIdx);
  const base = str.slice(0, suffixStart);
  const suffix = str.slice(suffixStart);
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*)(\/.*)?$/.exec(base);
  if (schemeMatch) {
    return { prefix: schemeMatch[1], path: schemeMatch[2] || '/', suffix };
  }
  const bareSchemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*:)(.*)$/.exec(base);
  if (bareSchemeMatch && !/^[A-Za-z]:[\\/]/.test(base)) {
    return { prefix: bareSchemeMatch[1], path: bareSchemeMatch[2] || '', suffix };
  }
  return { prefix: '', path: base, suffix };
}

/**
 * Resolves a `.frasm` import path relative to the importing document URI string.
 * @param {string} fromUriStr
 * @param {string} importPath
 * @returns {string}
 */
function resolveImportUriString(fromUriStr, importPath) {
  const cleanedImport = String(importPath || '').replace(/\\/g, '/');
  if (!cleanedImport) return fromUriStr;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(cleanedImport)) {
    return cleanedImport;
  }
  const { prefix, path, suffix } = splitUri(fromUriStr);
  const normPath = path.replace(/\\/g, '/');
  if (cleanedImport.startsWith('/')) {
    return `${prefix}/${normalizeSlashes(cleanedImport)}${suffix}`;
  }
  const lastSlash = normPath.lastIndexOf('/');
  const baseDir = lastSlash >= 0 ? normPath.slice(0, lastSlash) : '';
  const isAbs = normPath.startsWith('/');
  const joined = normalizeSlashes(baseDir ? `${baseDir}/${cleanedImport}` : cleanedImport);
  return `${prefix}${isAbs ? '/' : ''}${joined}${suffix}`;
}

/**
 * Computes a POSIX-style relative path for `importPath` relative to `entryBaseKey`.
 * @param {string} fromKey
 * @param {string} importPath
 * @returns {string}
 */
function resolveVirtualKey(fromKey, importPath) {
  const cleanedImport = String(importPath || '').replace(/\\/g, '/');
  if (cleanedImport.startsWith('/')) {
    return normalizeSlashes(cleanedImport);
  }
  const lastSlash = fromKey.lastIndexOf('/');
  const baseDir = lastSlash >= 0 ? fromKey.slice(0, lastSlash) : '';
  return normalizeSlashes(baseDir ? `${baseDir}/${cleanedImport}` : cleanedImport);
}

/**
 * Unescapes common backslash escapes inside a double-quoted `.frasm` import path literal.
 * @param {string} raw
 * @returns {string}
 */
function unescapeSimpleString(raw) {
  return String(raw || '').replace(/\\(["\\nrt])/g, (_m, ch) => {
    if (ch === 'n') return '\n';
    if (ch === 'r') return '\r';
    if (ch === 't') return '\t';
    return ch;
  });
}

/**
 * Appends `.frasm` when `rawPath` does not already end in `.frasm` (case-insensitive).
 * @param {string} rawPath
 * @returns {string}
 */
function withImplicitFrasmExt(rawPath) {
  const cleaned = String(rawPath || '').replace(/\\/g, '/').trim();
  if (!cleaned) return '';
  return /\.frasm$/i.test(cleaned) ? cleaned : `${cleaned}.frasm`;
}

/**
 * Scans `.frasm` source outside `//` comments and string literals to extract `config { modules { ... } }`
 * entries (both bare module names and quoted paths) with zero-based UTF-16 ranges, and detect
 * whether any top-level `capture` block is declared.
 * @param {string} text
 * @returns {{ modules: Array<{ path: string, rawPath: string, range: { startLine: number, startCol: number, endLine: number, endCol: number } }>, hasCapture: boolean }}
 */
function scanDocumentStructure(text) {
  const src = String(text || '');
  /** @type {Array<{ path: string, rawPath: string, range: { startLine: number, startCol: number, endLine: number, endCol: number } }>} */
  const modules = [];
  let hasCapture = false;
  let line = 0;
  let col = 0;
  let i = src.charCodeAt(0) === 0xfeff ? 1 : 0;

  let braceDepth = 0;
  /** @type {number | null} */
  let configDepth = null;
  /** @type {number | null} */
  let modulesDepth = null;
  /** @type {{ kind: string, value: string, depth: number } | null} */
  let prevToken = null;

  const advanceChar = () => {
    const ch = src[i];
    if (ch === '\r') {
      if (src[i + 1] === '\n') i += 2;
      else i += 1;
      line += 1;
      col = 0;
      return '\n';
    }
    if (ch === '\n') {
      i += 1;
      line += 1;
      col = 0;
      return '\n';
    }
    i += 1;
    col += 1;
    return ch;
  };

  while (i < src.length) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f') {
      advanceChar();
      continue;
    }
    if (ch === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n' && src[i] !== '\r') advanceChar();
      continue;
    }
    if (ch === '{') {
      const openingDepth = braceDepth;
      advanceChar();
      braceDepth += 1;
      if (prevToken && prevToken.kind === 'word' && openingDepth === 0 && prevToken.value === 'config') {
        configDepth = braceDepth;
      } else if (
        prevToken &&
        prevToken.kind === 'word' &&
        configDepth !== null &&
        openingDepth === configDepth &&
        prevToken.value === 'modules'
      ) {
        modulesDepth = braceDepth;
      }
      prevToken = { kind: 'sym', value: '{', depth: braceDepth };
      continue;
    }
    if (ch === '}') {
      advanceChar();
      if (modulesDepth !== null && braceDepth === modulesDepth) {
        modulesDepth = null;
      }
      if (configDepth !== null && braceDepth === configDepth) {
        configDepth = null;
      }
      braceDepth = Math.max(0, braceDepth - 1);
      prevToken = { kind: 'sym', value: '}', depth: braceDepth };
      continue;
    }
    if (ch === '"') {
      const startLine = line;
      const startCol = col;
      advanceChar();
      let raw = '';
      while (i < src.length && src[i] !== '\n' && src[i] !== '\r') {
        const sc = src[i];
        if (sc === '\\' && i + 1 < src.length) {
          raw += advanceChar();
          raw += advanceChar();
        } else if (sc === '"') {
          advanceChar();
          break;
        } else {
          raw += advanceChar();
        }
      }
      if (modulesDepth !== null && braceDepth === modulesDepth) {
        const unescaped = unescapeSimpleString(raw);
        if (unescaped.length > 0) {
          modules.push({
            path: unescaped,
            rawPath: raw,
            range: { startLine, startCol, endLine: line, endCol: col },
          });
        }
      }
      prevToken = { kind: 'string', value: raw, depth: braceDepth };
      continue;
    }
    if (modulesDepth !== null && braceDepth === modulesDepth) {
      const startLine = line;
      const startCol = col;
      let entry = '';
      while (
        i < src.length &&
        !/[ \t\r\n\f{}"']/.test(src[i]) &&
        !(src[i] === '/' && src[i + 1] === '/')
      ) {
        entry += advanceChar();
      }
      if (entry.length > 0) {
        modules.push({
          path: entry,
          rawPath: entry,
          range: { startLine, startCol, endLine: line, endCol: col },
        });
      }
      prevToken = { kind: 'word', value: entry, depth: braceDepth };
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let word = '';
      while (i < src.length && /[A-Za-z0-9_-]/.test(src[i])) {
        if (src[i] === '-' && src[i + 1] === '>') break;
        word += advanceChar();
      }
      if (braceDepth === 0 && word === 'capture') {
        hasCapture = true;
      }
      prevToken = { kind: 'word', value: word, depth: braceDepth };
      continue;
    }
    const sym = advanceChar();
    prevToken = { kind: 'sym', value: sym, depth: braceDepth };
  }

  return { modules, hasCapture };
}

/**
 * Removes `replace 'old' with 'new'` Quick Fix phrases from cross-file diagnostic messages and
 * help hints so `Ctrl+.` on an importer file never rewrites the wrong source buffer.
 * @param {string} message
 * @param {string} [help]
 * @returns {string}
 */
function stripCrossFileQuickFix(message, help) {
  const cleanMsg = String(message || 'Validation error')
    .replace(REPLACE_RE_GLOBAL, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!help) return cleanMsg;
  const keptLines = String(help)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !REPLACE_RE.test(line));
  if (keptLines.length === 0) return cleanMsg;
  return `${cleanMsg}\nHelp: ${keptLines.join('\n')}`;
}

/**
 * Normalizes a diagnostic file key for cross-file equality checks (slashes and leading `./`).
 * @param {string} fileKey
 * @returns {string}
 */
function normalizeFileKey(fileKey) {
  return normalizeSlashes(String(fileKey || ''));
}

/**
 * Builds a `vscode.Uri` from a string using `vscode.Uri.parse` when available, falling back to a
 * minimal URI-like object for stripped unit-test mocks.
 * @param {string} uriStr
 * @returns {any}
 */
function parseUriSafe(uriStr) {
  if (vscode.Uri && typeof vscode.Uri.parse === 'function') {
    return vscode.Uri.parse(uriStr);
  }
  const { prefix } = splitUri(uriStr);
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(prefix || uriStr);
  return {
    scheme: schemeMatch ? schemeMatch[1] : 'file',
    toString: () => uriStr,
  };
}

/** Filenames of the 10 built-in FrameAssembly standard-library modules under `stdlib/`. */
const STDLIB_FILENAMES = new Set([
  'arp.frasm',
  'dhcp.frasm',
  'dns.frasm',
  'icmp.frasm',
  'ndp.frasm',
  'quic.frasm',
  'sctp.frasm',
  'ssh.frasm',
  'tcp.frasm',
  'tls.frasm',
]);

/**
 * Extracts the file name segment from a URI string, preserving the `stdlib/<name>.frasm` suffix
 * for built-in standard-library modules so standalone editor validation allows their flow names.
 * @param {string} uriStr
 * @returns {string}
 */
function entryNameFromUri(uriStr) {
  const { path } = splitUri(uriStr);
  const norm = path.replace(/\\/g, '/');
  const slash = norm.lastIndexOf('/');
  const base = slash >= 0 ? norm.slice(slash + 1) : norm;
  if (
    STDLIB_FILENAMES.has(base) &&
    (norm === `stdlib/${base}` || norm.endsWith(`/stdlib/${base}`))
  ) {
    return `stdlib/${base}`;
  }
  return base;
}

/**
 * Finds the best importer `config { modules { ... } }` range for a cross-file diagnostic originating in
 * `diagFileKey`, walking `parentImportKey` up to a direct import declared in the entry document.
 * @param {vscode.TextDocument} entryDoc
 * @param {string} diagFileKey
 * @param {Array<{ path: string, rawPath: string, range: { startLine: number, startCol: number, endLine: number, endCol: number } }>} entryImports
 * @param {Map<string, string>} parentImportKey
 * @returns {vscode.Range}
 */
function findCrossFileImportRange(entryDoc, diagFileKey, entryImports, parentImportKey) {
  const target = normalizeFileKey(diagFileKey);
  /** @type {Map<string, { startLine: number, startCol: number, endLine: number, endCol: number }>} */
  const directByNorm = new Map();
  for (const imp of entryImports) {
    const exact = normalizeFileKey(imp.path);
    directByNorm.set(exact, imp.range);
    const withExt = normalizeFileKey(withImplicitFrasmExt(imp.path));
    if (!directByNorm.has(withExt)) {
      directByNorm.set(withExt, imp.range);
    }
  }
  let cur = target;
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const hit = directByNorm.get(cur) || directByNorm.get(normalizeFileKey(withImplicitFrasmExt(cur)));
    if (hit) {
      return toSymbolRange(entryDoc, hit);
    }
    cur = parentImportKey.get(cur) || '';
  }
  if (entryImports.length > 0) {
    return toSymbolRange(entryDoc, entryImports[0].range);
  }
  return clampDiagnosticRange(entryDoc, { start_line: 0, start_col: 0, end_line: 0, end_col: 0 });
}

/**
 * Converts raw WASM `IdeDiagnostic[]` into VS Code diagnostics, preserving `DiagnosticSeverity.Warning`,
 * routing imported-file errors onto the importer's `config { modules { ... } }` span prefixed with
 * `<path>:<line>:<col>:`, and stripping `replace 'old' with 'new'` Quick Fixes on cross-file entries.
 * @param {vscode.TextDocument} doc
 * @param {Array<any>} rawDiags
 * @param {{ entryName: string, entryImports?: Array<any>, parentImportKey?: Map<string, string> }} [ctx]
 * @returns {vscode.Diagnostic[]}
 */
function buildVscodeDiagnostics(doc, rawDiags, ctx) {
  const entryKey = normalizeFileKey(ctx && ctx.entryName ? ctx.entryName : '');
  const entryImports = (ctx && ctx.entryImports) || [];
  const parentImportKey = (ctx && ctx.parentImportKey) || new Map();
  const warnSeverity =
    vscode.DiagnosticSeverity && vscode.DiagnosticSeverity.Warning != null
      ? vscode.DiagnosticSeverity.Warning
      : 1;
  const errSeverity =
    vscode.DiagnosticSeverity && vscode.DiagnosticSeverity.Error != null
      ? vscode.DiagnosticSeverity.Error
      : 0;

  return (Array.isArray(rawDiags) ? rawDiags : []).map((d) => {
    const severity = d && d.severity === 'warning' ? warnSeverity : errSeverity;
    const rawFile = d && typeof d.file === 'string' && d.file.length > 0 ? d.file : '';
    const normDiagFile = rawFile ? normalizeFileKey(rawFile) : '';
    const isCrossFile = Boolean(normDiagFile && entryKey && normDiagFile !== entryKey);

    if (isCrossFile) {
      const range = findCrossFileImportRange(doc, normDiagFile, entryImports, parentImportKey);
      const line1 = Math.max(1, (Number.isFinite(d.start_line) ? Math.trunc(d.start_line) : 0) + 1);
      const col1 = Math.max(1, (Number.isFinite(d.start_col) ? Math.trunc(d.start_col) : 0) + 1);
      const body = stripCrossFileQuickFix(d.message, d.help);
      const diag = new vscode.Diagnostic(range, `${rawFile}:${line1}:${col1}: ${body}`, severity);
      diag.source = 'FrameAssembly';
      diag.code = 'cross-file';
      return diag;
    }

    const range = clampDiagnosticRange(doc, d);
    const message = d && d.help
      ? `${d.message}\nHelp: ${d.help}`
      : String((d && d.message) || 'Validation error');
    const diag = new vscode.Diagnostic(range, message, severity);
    diag.source = 'FrameAssembly';
    return diag;
  });
}

/**
 * Collects transitively linked virtual modules from `config { modules { ... } }` starting at
 * `entryDoc`, preferring open dirty editor buffers (`!doc.isClosed`) over
 * `vscode.workspace.fs.readFile` and applying implicit `.frasm` extension resolution.
 * @param {vscode.TextDocument} entryDoc
 * @param {{ textDocuments?: Array<vscode.TextDocument>, fs?: { readFile: (uri: any) => Promise<Uint8Array> } }} workspaceApi
 * @returns {Promise<{ entryName: string, entryImports: Array<any>, hasCapture: boolean, virtualFiles: Record<string, string>, directDepUris: Set<string>, parentImportKey: Map<string, string> }>}
 */
async function collectVirtualProject(entryDoc, workspaceApi) {
  const entryUriStr = entryDoc.uri.toString();
  const entryName = entryNameFromUri(entryUriStr) || 'main.frasm';
  const entryText = entryDoc.getText();
  const entryStruct = scanDocumentStructure(entryText);

  /** @type {Map<string, vscode.TextDocument>} */
  const openByUri = new Map();
  for (const openDoc of (workspaceApi && workspaceApi.textDocuments) || []) {
    if (openDoc && !openDoc.isClosed && openDoc.uri) {
      openByUri.set(openDoc.uri.toString(), openDoc);
    }
  }

  /** @type {Record<string, string>} */
  const virtualFiles = {};
  /** @type {Set<string>} */
  const depUris = new Set();
  /** @type {Map<string, string>} */
  const parentImportKey = new Map();
  /** @type {Set<string>} */
  const visitedUris = new Set([entryUriStr]);

  /** @type {Array<{ uriStr: string, vkey: string, modules: Array<any>, depth: number }>} */
  const queue = [{ uriStr: entryUriStr, vkey: entryName, modules: entryStruct.modules, depth: 0 }];
  let loadedCount = 0;

  while (queue.length > 0 && loadedCount < MAX_VIRTUAL_PROJECT_FILES) {
    const current = queue.shift();
    if (!current) break;
    for (const imp of current.modules) {
      if (!imp.path) continue;
      const candidates = [imp.path];
      const withExt = withImplicitFrasmExt(imp.path);
      if (withExt && withExt !== imp.path) {
        candidates.push(withExt);
      }

      for (const cand of candidates) {
        depUris.add(resolveImportUriString(current.uriStr, cand));
      }

      let resolvedUriStr = '';
      let resolvedVkey = '';
      let content = null;

      for (const cand of candidates) {
        const candUriStr = resolveImportUriString(current.uriStr, cand);
        const candVkey = resolveVirtualKey(current.vkey, cand);
        if (visitedUris.has(candUriStr)) {
          resolvedUriStr = candUriStr;
          resolvedVkey = candVkey;
          break;
        }
        const openBuf = openByUri.get(candUriStr);
        if (openBuf && !openBuf.isClosed) {
          resolvedUriStr = candUriStr;
          resolvedVkey = candVkey;
          content = openBuf.getText();
          break;
        }
        if (workspaceApi && workspaceApi.fs && typeof workspaceApi.fs.readFile === 'function') {
          try {
            const bytes = await workspaceApi.fs.readFile(parseUriSafe(candUriStr));
            resolvedUriStr = candUriStr;
            resolvedVkey = candVkey;
            content = new TextDecoder('utf-8').decode(bytes);
            break;
          } catch {
            // Try implicit `.frasm` candidate next.
          }
        }
      }

      if (!resolvedUriStr) continue;
      if (current.depth > 0 && !parentImportKey.has(resolvedVkey)) {
        parentImportKey.set(resolvedVkey, current.vkey);
      }
      if (visitedUris.has(resolvedUriStr) || content == null) continue;
      visitedUris.add(resolvedUriStr);
      if (loadedCount >= MAX_VIRTUAL_PROJECT_FILES) break;

      loadedCount += 1;
      virtualFiles[resolvedVkey] = content;
      const nested = scanDocumentStructure(content);
      queue.push({
        uriStr: resolvedUriStr,
        vkey: resolvedVkey,
        modules: nested.modules,
        depth: current.depth + 1,
      });
    }
  }

  return {
    entryName,
    entryImports: entryStruct.modules,
    hasCapture: entryStruct.hasCapture,
    virtualFiles,
    directDepUris: depUris,
    parentImportKey,
  };
}

/**
 * Builds fast lookup maps from WASM `getFrasmLanguageData()` output.
 * @param {any} raw
 */
function buildLanguageIndex(raw) {
  const protocols = Array.isArray(raw && raw.protocols) ? raw.protocols : [];
  /** @type {Map<string, any>} */
  const protocolMap = new Map();
  /** @type {Map<string, string[]>} */
  const modifierOwners = new Map();
  for (const p of protocols) {
    if (!p || !p.keyword) continue;
    protocolMap.set(p.keyword, p);
    if (Array.isArray(p.modifiers)) {
      for (const m of p.modifiers) {
        let list = modifierOwners.get(m);
        if (!list) {
          list = [];
          modifierOwners.set(m, list);
        }
        list.push(p.keyword);
      }
    }
  }
  const preludeFlows = Array.isArray(raw && raw.preludeFlows) ? raw.preludeFlows : [];
  /** @type {Map<string, any>} */
  const preludeFlowMap = new Map();
  for (const pf of preludeFlows) {
    if (pf && pf.name) {
      preludeFlowMap.set(String(pf.name).toLowerCase(), pf);
    }
  }
  const universalModifiers = Array.isArray(raw && raw.universalModifiers) ? raw.universalModifiers : [];
  const structuralKeywords = Array.isArray(raw && raw.structuralKeywords) ? raw.structuralKeywords : [];
  const timeUnits = Array.isArray(raw && raw.timeUnits) ? raw.timeUnits : [];
  const snmpValueKeywords = Array.isArray(raw && raw.snmpValueKeywords) ? raw.snmpValueKeywords : [];
  return {
    protocols,
    protocolMap,
    preludeFlows,
    preludeFlowMap,
    modifierOwners,
    universalModifiers,
    universalSet: new Set(universalModifiers),
    structuralKeywords,
    structuralSet: new Set(structuralKeywords),
    timeUnits,
    snmpValueKeywords,
    snmpValueSet: new Set(snmpValueKeywords),
  };
}

/**
 * Returns the cached language registry index from an initialized WASM module, if available.
 * @param {any} wasm
 */
function getLanguageIndex(wasm) {
  if (cachedLangIndex) return cachedLangIndex;
  const fn = wasm && (wasm.getFrasmLanguageData || wasm.get_frasm_language_data);
  if (typeof fn !== 'function') return null;
  cachedLangIndex = buildLanguageIndex(fn());
  return cachedLangIndex;
}

/**
 * Lazily loads `./wasm/frameassembly_wasm.js` + `frameassembly_wasm_bg.wasm` via `vscode.workspace.fs.readFile`,
 * preferring asynchronous `await mod.default({ module_or_path: wasmBytes })` so Chromium Web Extension Hosts
 * (`vscode.dev`) never hit synchronous main-thread `WebAssembly.Module` size limits.
 * @param {vscode.ExtensionContext} context
 * @param {vscode.OutputChannel} [outputChannel]
 * @returns {Promise<any>}
 */
async function ensureWasm(context, outputChannel) {
  if (wasmApi) return wasmApi;
  if (wasmInitPromise) return wasmInitPromise;

  wasmInitPromise = (async () => {
    const jsUri = vscode.Uri.joinPath(context.extensionUri, 'wasm', 'frameassembly_wasm.js');
    const wasmUri = vscode.Uri.joinPath(context.extensionUri, 'wasm', 'frameassembly_wasm_bg.wasm');
    let mod;
    if (jsUri.scheme === 'file') {
      const { pathToFileURL } = require('url');
      mod = await import(pathToFileURL(jsUri.fsPath).href);
    } else {
      try {
        mod = await import(jsUri.toString(true));
      } catch (importErr) {
        if (outputChannel) {
          outputChannel.appendLine(
            `[FrameAssembly] Direct WASM JS import failed (${jsUri.toString(true)}), falling back to Blob URL: ${formatError(importErr)}`
          );
        }
        const jsSource = new TextDecoder('utf-8').decode(await vscode.workspace.fs.readFile(jsUri));
        const blobUrl = URL.createObjectURL(new Blob([jsSource], { type: 'text/javascript' }));
        try {
          mod = await import(blobUrl);
        } finally {
          URL.revokeObjectURL(blobUrl);
        }
      }
    }
    const wasmBytes = await vscode.workspace.fs.readFile(wasmUri);
    if (typeof mod.default === 'function') {
      await mod.default({ module_or_path: wasmBytes });
    } else if (typeof mod.initSync === 'function') {
      mod.initSync({ module: wasmBytes });
    }
    wasmApi = mod;
    return mod;
  })();

  try {
    return await wasmInitPromise;
  } catch (err) {
    wasmInitPromise = null;
    if (outputChannel) {
      outputChannel.appendLine(
        `[FrameAssembly] Failed to initialize WebAssembly validator: ${formatError(err)}`
      );
    }
    throw err;
  }
}

/**
 * Clamps a zero-based UTF-16 `(line, col)` pair into valid bounds for `document`.
 * @param {vscode.TextDocument} document
 * @param {number} line
 * @param {number} col
 * @returns {vscode.Position}
 */
function clampPosition(document, line, col) {
  const lineCount = Math.max(0, Number(document && document.lineCount) || 0);
  if (lineCount === 0) {
    return new vscode.Position(0, 0);
  }
  const rawLine = Number.isFinite(line) ? Math.trunc(line) : 0;
  const safeLine = Math.min(Math.max(0, rawLine), lineCount - 1);
  const lineText = document.lineAt(safeLine).text || '';
  const rawCol = Number.isFinite(col) ? Math.trunc(col) : 0;
  const safeCol = Math.min(Math.max(0, rawCol), lineText.length);
  return new vscode.Position(safeLine, safeCol);
}

/**
 * Converts a WASM `{ startLine, startCol, endLine, endCol }` symbol span into a clamped `vscode.Range`.
 * @param {vscode.TextDocument} document
 * @param {{ startLine: number, startCol: number, endLine: number, endCol: number }} r
 * @returns {vscode.Range}
 */
function toSymbolRange(document, r) {
  return new vscode.Range(
    clampPosition(document, r && r.startLine, r && r.startCol),
    clampPosition(document, r && r.endLine, r && r.endCol)
  );
}

/**
 * Clamps a raw WASM diagnostic span into a valid `vscode.Range`, preserving UTF-16 astral surrogate
 * pairs (`0xD800..0xDBFF` + `0xDC00..0xDFFF`) at both mid-line zero-width spans and trailing EOF.
 * @param {vscode.TextDocument} document
 * @param {{ start_line: number, start_col: number, end_line: number, end_col: number }} diag
 * @returns {vscode.Range}
 */
function clampDiagnosticRange(document, diag) {
  let startPos = clampPosition(document, diag && diag.start_line, diag && diag.start_col);
  let endPos = clampPosition(document, diag && diag.end_line, diag && diag.end_col);

  const isBefore =
    typeof endPos.isBefore === 'function'
      ? endPos.isBefore(startPos)
      : endPos.line < startPos.line ||
        (endPos.line === startPos.line && endPos.character < startPos.character);
  if (isBefore) {
    endPos = startPos;
  }

  const isEqual =
    typeof endPos.isEqual === 'function'
      ? endPos.isEqual(startPos)
      : endPos.line === startPos.line && endPos.character === startPos.character;

  if (isEqual && document && document.lineCount > 0) {
    const lineText = document.lineAt(startPos.line).text || '';
    if (startPos.character < lineText.length) {
      const code = lineText.charCodeAt(startPos.character);
      const nextCode = startPos.character + 1 < lineText.length ? lineText.charCodeAt(startPos.character + 1) : 0;
      const step =
        code >= 0xd800 && code <= 0xdbff && nextCode >= 0xdc00 && nextCode <= 0xdfff ? 2 : 1;
      endPos = new vscode.Position(startPos.line, startPos.character + step);
    } else if (lineText.length > 0) {
      const lastCode = lineText.charCodeAt(lineText.length - 1);
      const prevCode = lineText.length >= 2 ? lineText.charCodeAt(lineText.length - 2) : 0;
      const step =
        lastCode >= 0xdc00 && lastCode <= 0xdfff && prevCode >= 0xd800 && prevCode <= 0xdbff
          ? 2
          : 1;
      startPos = new vscode.Position(startPos.line, lineText.length - step);
      endPos = new vscode.Position(startPos.line, lineText.length);
    }
  }

  return new vscode.Range(startPos, endPos);
}

/**
 * Resolves the exact replacement `vscode.Range` for `oldToken` from `diagRange`, falling back to
 * an unambiguous single-occurrence match on the diagnostic line (e.g. `10MS` -> `ms` suffix).
 * @param {vscode.TextDocument} document
 * @param {vscode.Range} diagRange
 * @param {string} oldToken
 * @returns {vscode.Range | null}
 */
function resolveReplacementRange(document, diagRange, oldToken) {
  if (!document || !diagRange || !oldToken || diagRange.start.line >= document.lineCount) {
    return null;
  }
  const lineIdx = diagRange.start.line;
  const lineText = document.lineAt(lineIdx).text || '';
  if (
    diagRange.end.line === lineIdx &&
    lineText.slice(diagRange.start.character, diagRange.end.character) === oldToken
  ) {
    return diagRange;
  }
  const first = lineText.indexOf(oldToken);
  if (first >= 0 && lineText.indexOf(oldToken, first + 1) === -1) {
    return new vscode.Range(
      new vscode.Position(lineIdx, first),
      new vscode.Position(lineIdx, first + oldToken.length)
    );
  }
  return null;
}

/**
 * Strips a trailing `//` comment outside double-quoted string literals from a single line prefix.
 * @param {string} linePrefix
 * @returns {{ clean: string, inComment: boolean, inString: boolean }}
 */
function scanLinePrefixState(linePrefix) {
  let inString = false;
  for (let i = 0; i < linePrefix.length; i++) {
    const ch = linePrefix[i];
    if (inString) {
      if (ch === '\\') i++;
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
    } else if (ch === '/' && linePrefix[i + 1] === '/') {
      return { clean: linePrefix.slice(0, i), inComment: true, inString: false };
    }
  }
  return { clean: linePrefix, inComment: false, inString };
}

/**
 * Classifies the active completion context on `linePrefix` up to the cursor column.
 * @param {string} linePrefix
 * @param {Map<string, any>} protocolMap
 * @returns {{ kind: string, activeProto?: string }}
 */
function getLineCompletionContext(linePrefix, protocolMap) {
  const { clean, inComment, inString } = scanLinePrefixState(linePrefix);
  if (inComment || inString) return { kind: 'none' };

  if (/\bwait\s+\d+[A-Za-z]*$/.test(clean)) {
    return { kind: 'timeUnit' };
  }

  const arrowMatch = /(?:->|<-)\s+([A-Za-z_][A-Za-z0-9_-]*)\s+(.*)$/.exec(clean);
  if (arrowMatch) {
    const afterDst = arrowMatch[2];
    const parts = afterDst.trim().length > 0 ? afterDst.trim().split(/\s+/) : [];
    const endsWithSpace = /\s$/.test(afterDst);
    const completedTokens = endsWithSpace ? parts : parts.slice(0, -1);

    let activeProto;
    for (const tok of completedTokens) {
      if (protocolMap && protocolMap.has(tok) && tok !== 'vlan' && tok !== 'qinq' && tok !== 'mpls') {
        activeProto = tok;
        break;
      }
    }
    if (!activeProto && completedTokens.length > 0 && protocolMap && protocolMap.has(completedTokens[0])) {
      activeProto = completedTokens[0];
    }

    const prevCompleted = completedTokens[completedTokens.length - 1];
    if (prevCompleted === 'transport') {
      return { kind: 'transport', activeProto };
    }
    if (!activeProto) {
      return { kind: 'protocol' };
    }
    return { kind: 'modifier', activeProto };
  }

  return { kind: 'general' };
}

/**
 * Returns `true` when `position` lies inside `ideRange`.
 * @param {{ startLine: number, startCol: number, endLine: number, endCol: number }} ideRange
 * @param {vscode.Position} position
 * @returns {boolean}
 */
function rangeContainsPosition(ideRange, position) {
  if (!ideRange || !position) return false;
  if (position.line < ideRange.startLine || position.line > ideRange.endLine) return false;
  if (position.line === ideRange.startLine && position.character < ideRange.startCol) return false;
  if (position.line === ideRange.endLine && position.character > ideRange.endCol) return false;
  return true;
}

/**
 * Injects a mock WASM API module for Node.js unit tests.
 * @param {any} mockMod
 */
function __setWasmForTests(mockMod) {
  wasmApi = mockMod;
  wasmInitPromise = mockMod ? Promise.resolve(mockMod) : null;
  cachedLangIndex = null;
}

/**
 * Activates live read-only `.frasm` linting, Quick Fixes, Hover, Outline, Go-to-Definition, and Completions.
 * @param {vscode.ExtensionContext} context
 */
function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('frameassembly');
  const outputChannel = vscode.window.createOutputChannel('FrameAssembly');
  context.subscriptions.push(diagnostics, outputChannel);
  /** @type {Map<string, ReturnType<typeof setTimeout>>} */
  const debounceTimers = new Map();
  /** @type {Map<string, { version: number, symbols: any }>} */
  const symbolCache = new Map();
  /** @type {Map<string, Set<string>>} */
  const forwardDeps = new Map();
  /** @type {Map<string, Set<string>>} */
  const reverseDeps = new Map();

  /**
   * Replaces tracked import edges for `importerUri` so changes to imported library tabs
   * re-validate all open importers without stale references.
   * @param {string} importerUri
   * @param {Set<string>} newDeps
   */
  function updateDependencyGraph(importerUri, newDeps) {
    const prevDeps = forwardDeps.get(importerUri);
    if (prevDeps) {
      for (const oldDep of prevDeps) {
        const rev = reverseDeps.get(oldDep);
        if (rev) {
          rev.delete(importerUri);
          if (rev.size === 0) reverseDeps.delete(oldDep);
        }
      }
    }
    if (newDeps.size === 0) {
      forwardDeps.delete(importerUri);
      return;
    }
    forwardDeps.set(importerUri, new Set(newDeps));
    for (const dep of newDeps) {
      let rev = reverseDeps.get(dep);
      if (!rev) {
        rev = new Set();
        reverseDeps.set(dep, rev);
      }
      rev.add(importerUri);
    }
  }

  /**
   * Re-validates any open importer documents that directly or transitively depend on `changedUri`.
   * @param {string} changedUri
   * @param {Set<string>} [seen]
   */
  function revalidateDependents(changedUri, seen = new Set()) {
    const dependents = reverseDeps.get(changedUri);
    if (!dependents || dependents.size === 0) return;
    for (const importerUri of dependents) {
      if (seen.has(importerUri)) continue;
      seen.add(importerUri);
      const openDoc = vscode.workspace.textDocuments.find(
        (d) => d && !d.isClosed && d.languageId === 'frameassembly' && d.uri.toString() === importerUri
      );
      if (openDoc) {
        validateDocumentNow(openDoc, false);
        revalidateDependents(importerUri, seen);
      }
    }
  }

  /**
   * Returns cached or freshly analyzed `IdeSymbolAnalysis` for `doc`.
   * @param {any} wasm
   * @param {vscode.TextDocument} doc
   */
  function getDocumentSymbols(wasm, doc) {
    const key = doc.uri.toString();
    const cached = symbolCache.get(key);
    if (cached && cached.version === doc.version) return cached.symbols;
    const analyzeFn = wasm && (wasm.analyzeFrasmSymbols || wasm.analyze_frasm_symbols);
    if (typeof analyzeFn !== 'function') return { hosts: [], flows: [] };
    const symbols = analyzeFn(doc.getText()) || { hosts: [], flows: [] };
    symbolCache.set(key, { version: doc.version, symbols });
    return symbols;
  }

  /**
   * Validates `doc` via WASM (using virtual multi-file import resolution when available and
   * allowing standalone library files with zero `capture {}` blocks), updates its UTF-16
   * `DiagnosticCollection` entries, and discards stale results across async boundaries.
   * @param {vscode.TextDocument} doc
   * @param {boolean} [notifyDependents]
   */
  async function validateDocumentNow(doc, notifyDependents = true) {
    if (!doc || doc.isClosed || doc.languageId !== 'frameassembly') return;
    const expectedVersion = doc.version;
    const docUriStr = doc.uri.toString();
    try {
      const wasm = await ensureWasm(context, outputChannel);
      if (doc.isClosed || doc.languageId !== 'frameassembly' || doc.version !== expectedVersion) {
        return;
      }
      const validateProjectFn =
        wasm && (wasm.validateFrasmProject || wasm.validate_frasm_project);
      const validateFn = wasm && (wasm.validateFrasm || wasm.validate_frasm);
      if (typeof validateProjectFn !== 'function' && typeof validateFn !== 'function') {
        throw new Error('FrameAssembly WASM module does not export validateFrasm');
      }

      const project = await collectVirtualProject(doc, vscode.workspace);
      if (doc.isClosed || doc.languageId !== 'frameassembly' || doc.version !== expectedVersion) {
        return;
      }
      updateDependencyGraph(docUriStr, project.directDepUris);

      const allowLibrary = !project.hasCapture;
      const rawDiags =
        typeof validateProjectFn === 'function'
          ? validateProjectFn(project.entryName, doc.getText(), project.virtualFiles, allowLibrary) || []
          : validateFn(doc.getText()) || [];

      const vscDiags = buildVscodeDiagnostics(doc, rawDiags, {
        entryName: project.entryName,
        entryImports: project.entryImports,
        parentImportKey: project.parentImportKey,
      });
      diagnostics.set(doc.uri, vscDiags);

      if (notifyDependents) {
        revalidateDependents(docUriStr, new Set([docUriStr]));
      }
    } catch (err) {
      outputChannel.appendLine(
        `[FrameAssembly] Validation error for ${doc.uri ? doc.uri.toString() : '<unknown>'}: ${formatError(err)}`
      );
    }
  }

  /**
   * Schedules a 120ms debounced validation pass for `doc`.
   * @param {vscode.TextDocument} doc
   */
  function scheduleValidation(doc) {
    if (!doc || doc.languageId !== 'frameassembly') return;
    const key = doc.uri.toString();
    const prev = debounceTimers.get(key);
    if (prev) clearTimeout(prev);
    debounceTimers.set(
      key,
      setTimeout(() => {
        debounceTimers.delete(key);
        validateDocumentNow(doc);
      }, 120)
    );
  }

  for (const doc of vscode.workspace.textDocuments) validateDocumentNow(doc, false);

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => validateDocumentNow(doc, true)),
    vscode.workspace.onDidChangeTextDocument((e) => scheduleValidation(e.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      const timer = debounceTimers.get(key);
      if (timer) {
        clearTimeout(timer);
        debounceTimers.delete(key);
      }
      symbolCache.delete(key);
      updateDependencyGraph(key, new Set());
      diagnostics.delete(doc.uri);
      revalidateDependents(key, new Set([key]));
    }),
    {
      dispose() {
        for (const t of debounceTimers.values()) clearTimeout(t);
        debounceTimers.clear();
        symbolCache.clear();
        forwardDeps.clear();
        reverseDeps.clear();
      },
    }
  );

  const selector = { language: 'frameassembly' };

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      selector,
      {
        provideCodeActions(document, _range, actionContext) {
          const actions = [];
          for (const diagnostic of actionContext.diagnostics) {
            if (diagnostic.source !== 'FrameAssembly') continue;
            if (diagnostic.code === 'cross-file') continue;
            const match = REPLACE_RE.exec(diagnostic.message);
            if (!match) continue;
            const [, oldToken, newToken] = match;
            const range = resolveReplacementRange(document, diagnostic.range, oldToken);
            if (!range) continue;
            const fix = new vscode.CodeAction(
              `Replace '${oldToken}' with '${newToken}'`,
              vscode.CodeActionKind.QuickFix
            );
            fix.edit = new vscode.WorkspaceEdit();
            fix.edit.replace(document.uri, range, newToken);
            fix.diagnostics = [diagnostic];
            fix.isPreferred = true;
            actions.push(fix);
          }
          return actions;
        },
      },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    ),

    vscode.languages.registerDocumentSymbolProvider(selector, {
      async provideDocumentSymbols(document) {
        try {
          const wasm = await ensureWasm(context, outputChannel);
          const syms = getDocumentSymbols(wasm, document);
          const out = [];
          for (const h of syms.hosts || []) {
            const detail = [h.ip || 'L2 MAC-only', h.derivedMac].filter(Boolean).join(' · ');
            out.push(
              new vscode.DocumentSymbol(
                h.name,
                detail,
                vscode.SymbolKind.Constant,
                toSymbolRange(document, h.range),
                toSymbolRange(document, h.selectionRange)
              )
            );
          }
          for (const f of syms.flows || []) {
            const params = (f.params || []).map((p) => p.name).join(', ');
            out.push(
              new vscode.DocumentSymbol(
                f.name,
                `(${params})`,
                vscode.SymbolKind.Function,
                toSymbolRange(document, f.range),
                toSymbolRange(document, f.selectionRange)
              )
            );
          }
          if (syms.capture) {
            out.push(
              new vscode.DocumentSymbol(
                'capture',
                'capture output block',
                vscode.SymbolKind.Module,
                toSymbolRange(document, syms.capture.range),
                toSymbolRange(document, syms.capture.selectionRange)
              )
            );
          }
          return out;
        } catch {
          return [];
        }
      },
    }),

    vscode.languages.registerDefinitionProvider(selector, {
      async provideDefinition(document, position) {
        const wordRange = document.getWordRangeAtPosition(position, WORD_RE);
        if (!wordRange) return null;
        const word = document.getText(wordRange);
        const lower = word.toLowerCase();
        try {
          const wasm = await ensureWasm(context, outputChannel);
          const syms = getDocumentSymbols(wasm, document);
          for (const f of syms.flows || []) {
            if (rangeContainsPosition(f.range, position)) {
              const param = (f.params || []).find((p) => p.name.toLowerCase() === lower);
              if (param) {
                return new vscode.Location(document.uri, toSymbolRange(document, param.selectionRange));
              }
            }
          }
          const host = (syms.hosts || []).find((h) => h.name.toLowerCase() === lower);
          if (host) {
            return new vscode.Location(document.uri, toSymbolRange(document, host.selectionRange));
          }
          const flow = (syms.flows || []).find((f) => f.name.toLowerCase() === lower);
          if (flow) {
            return new vscode.Location(document.uri, toSymbolRange(document, flow.selectionRange));
          }
        } catch {
          return null;
        }
        return null;
      },
    }),

    vscode.languages.registerHoverProvider(selector, {
      async provideHover(document, position) {
        const lineText = document.lineAt(position.line).text || '';
        if (scanLinePrefixState(lineText.slice(0, position.character)).inComment) return null;
        const wordRange = document.getWordRangeAtPosition(position, WORD_RE);
        if (!wordRange) return null;
        const word = document.getText(wordRange);
        const lower = word.toLowerCase();
        try {
          const wasm = await ensureWasm(context, outputChannel);
          const syms = getDocumentSymbols(wasm, document);
          const lang = getLanguageIndex(wasm);

          for (const f of syms.flows || []) {
            if (rangeContainsPosition(f.range, position)) {
              const param = (f.params || []).find((p) => p.name.toLowerCase() === lower);
              if (param) {
                const params = (f.params || []).map((p) => p.name).join(', ');
                return new vscode.Hover(
                  new vscode.MarkdownString(`**\`${param.name}\`** — Endpoint parameter of \`flow ${f.name}(${params})\``),
                  wordRange
                );
              }
            }
          }

          const host = (syms.hosts || []).find((h) => h.name.toLowerCase() === lower);
          if (host) {
            const ipLabel = host.ip ? `IP \`${host.ip}\`` : 'Layer 2 MAC-only';
            let macLabel;
            if (
              host.derivedMac &&
              (host.derivedMac.startsWith('alias -> ') || host.derivedMac.startsWith('random ('))
            ) {
              macLabel = `MAC \`${host.derivedMac}\``;
            } else if (host.mac) {
              macLabel = `MAC \`${host.mac}\``;
            } else {
              macLabel = `Default MAC \`${host.derivedMac}\``;
            }
            return new vscode.Hover(
              new vscode.MarkdownString(`**\`host ${host.name}\`** — ${ipLabel} · ${macLabel}`),
              wordRange
            );
          }

          const flow = (syms.flows || []).find((f) => f.name.toLowerCase() === lower);
          if (flow) {
            const params = (flow.params || []).map((p) => p.name).join(', ');
            return new vscode.Hover(
              new vscode.MarkdownString(`**\`flow ${flow.name}(${params})\`**`),
              wordRange
            );
          }

          if (!lang) return null;

          const prelude = lang.preludeFlowMap && lang.preludeFlowMap.get(lower);
          if (prelude) {
            const summaryText = prelude.summary ? `\n\n${prelude.summary}` : '';
            return new vscode.Hover(
              new vscode.MarkdownString(
                `**\`${prelude.signature}\`** — Built-in prelude flow (\`${prelude.module}\`)${summaryText}`
              ),
              wordRange
            );
          }

          const proto = lang.protocolMap.get(word);
          if (proto) {
            const portPart = proto.defaultPort != null ? ` · default dstport \`${proto.defaultPort}\`` : '';
            const tpPart =
              proto.transports && proto.transports.length > 0
                ? `\n\nTransport overrides: \`transport ${proto.transports.join(' | ')}\``
                : '';
            const mods =
              proto.modifiers && proto.modifiers.length > 0
                ? `\n\nModifiers (${proto.modifiers.length}): \`${proto.modifiers.slice(0, 24).join('`, `')}\`${proto.modifiers.length > 24 ? ', …' : ''}`
                : '';
            return new vscode.Hover(
              new vscode.MarkdownString(
                `**${proto.displayLabel}** (\`${proto.keyword}\`) — OSI ${proto.layer} · ${proto.defaultTransport}${portPart}${tpPart}${mods}`
              ),
              wordRange
            );
          }

          if (lang.universalSet.has(word)) {
            return new vscode.Hover(
              new vscode.MarkdownString(`**\`${word}\`** — Universal FrameAssembly packet/header modifier`),
              wordRange
            );
          }

          const owners = lang.modifierOwners.get(word);
          if (owners && owners.length > 0) {
            const sample = owners.slice(0, 8).join('`, `');
            const more = owners.length > 8 ? `, … (${owners.length} protocols)` : '';
            return new vscode.Hover(
              new vscode.MarkdownString(`**\`${word}\`** — Protocol modifier for \`${sample}\`${more}`),
              wordRange
            );
          }
        } catch {
          return null;
        }
        return null;
      },
    }),

    vscode.languages.registerCompletionItemProvider(selector, {
      async provideCompletionItems(document, position) {
        try {
          const wasm = await ensureWasm(context, outputChannel);
          const lang = getLanguageIndex(wasm);
          const syms = getDocumentSymbols(wasm, document);
          if (!lang) return [];

          const linePrefix = (document.lineAt(position.line).text || '').slice(0, position.character);
          const ctx = getLineCompletionContext(linePrefix, lang.protocolMap);
          if (ctx.kind === 'none') return [];

          const items = [];
          const pushKw = (label, kind, detail, sortPrefix) => {
            const item = new vscode.CompletionItem(label, kind);
            item.detail = detail;
            item.sortText = `${sortPrefix}_${label}`;
            items.push(item);
          };

          if (ctx.kind === 'timeUnit') {
            for (const u of lang.timeUnits) {
              pushKw(u, vscode.CompletionItemKind.Unit, 'wait duration unit', '0');
            }
            return items;
          }

          if (ctx.kind === 'transport') {
            const p = ctx.activeProto ? lang.protocolMap.get(ctx.activeProto) : null;
            const list = p && p.transports && p.transports.length > 0 ? p.transports : ['tcp', 'udp', 'sctp', 'dccp', 'udplite'];
            for (const tp of list) {
              pushKw(tp, vscode.CompletionItemKind.EnumMember, 'L4 transport carrier', '0');
            }
            return items;
          }

          if (ctx.kind === 'protocol') {
            for (const p of lang.protocols) {
              const port = p.defaultPort != null ? ` :${p.defaultPort}` : '';
              pushKw(p.keyword, vscode.CompletionItemKind.Module, `${p.layer} · ${p.defaultTransport}${port}`, '0');
            }
            return items;
          }

          if (ctx.kind === 'modifier' && ctx.activeProto) {
            const p = lang.protocolMap.get(ctx.activeProto);
            const seen = new Set();
            if (p && Array.isArray(p.modifiers)) {
              for (const m of p.modifiers) {
                seen.add(m);
                pushKw(m, vscode.CompletionItemKind.Property, `${p.keyword} modifier`, '0');
              }
            }
            for (const m of lang.universalModifiers) {
              if (!seen.has(m)) {
                seen.add(m);
                pushKw(m, vscode.CompletionItemKind.Keyword, 'universal modifier', '1');
              }
            }
            if (ctx.activeProto === 'snmp1' || ctx.activeProto === 'snmp2' || ctx.activeProto === 'snmp3') {
              for (const m of lang.snmpValueKeywords) {
                if (!seen.has(m)) {
                  seen.add(m);
                  pushKw(m, vscode.CompletionItemKind.Value, 'SNMP value/crypto keyword', '2');
                }
              }
            }
            return items;
          }

          const inHost = (syms.hosts || []).some((h) => rangeContainsPosition(h.range, position));
          if (inHost) {
            pushKw('ip', vscode.CompletionItemKind.Property, 'Host IPv4 or IPv6 address (or random [<cidr>])', '0');
            pushKw('ipv4', vscode.CompletionItemKind.Property, 'Host IPv4 address (or random [<cidr>])', '0');
            pushKw('ipv6', vscode.CompletionItemKind.Property, 'Host IPv6 address (or random [<cidr>])', '0');
            pushKw('mac', vscode.CompletionItemKind.Property, 'Host MAC address, random, or alias', '0');
            pushKw('random', vscode.CompletionItemKind.Keyword, 'Generate random address', '1');
            return items;
          }

          for (const f of syms.flows || []) {
            if (rangeContainsPosition(f.range, position)) {
              for (const p of f.params || []) {
                pushKw(p.name, vscode.CompletionItemKind.Variable, `flow ${f.name} parameter`, '0');
              }
            }
          }
          for (const h of syms.hosts || []) {
            pushKw(h.name, vscode.CompletionItemKind.Constant, h.ip ? `host (${h.ip})` : 'host (L2 MAC)', '0');
          }
          for (const f of syms.flows || []) {
            const params = (f.params || []).map((p) => p.name).join(', ');
            pushKw(f.name, vscode.CompletionItemKind.Function, `flow (${params})`, '1');
          }
          for (const pf of lang.preludeFlows || []) {
            const item = new vscode.CompletionItem(pf.name, vscode.CompletionItemKind.Function);
            item.detail = `${pf.signature} · ${pf.module}`;
            if (pf.summary && typeof vscode.MarkdownString === 'function') {
              item.documentation = new vscode.MarkdownString(pf.summary);
            }
            item.sortText = `1_${pf.name}`;
            items.push(item);
          }
          for (const kw of lang.structuralKeywords) {
            pushKw(kw, vscode.CompletionItemKind.Keyword, 'FrameAssembly keyword', '2');
          }
          return items;
        } catch {
          return [];
        }
      },
    })
  );
}

/**
 * Releases cached WASM handles when the extension deactivates.
 */
function deactivate() {
  wasmApi = null;
  wasmInitPromise = null;
  cachedLangIndex = null;
}

module.exports = {
  activate,
  deactivate,
  _testing: {
    clampPosition,
    clampDiagnosticRange,
    resolveReplacementRange,
    getLineCompletionContext,
    scanDocumentStructure,
    withImplicitFrasmExt,
    stripCrossFileQuickFix,
    resolveImportUriString,
    resolveVirtualKey,
    buildVscodeDiagnostics,
    collectVirtualProject,
    entryNameFromUri,
    __setWasmForTests,
  },
};
