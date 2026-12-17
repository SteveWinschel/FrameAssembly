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
/** Identifier pattern matching FrameAssembly keywords and hyphenated user identifiers. */
const WORD_RE = /[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*/;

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
  const universalModifiers = Array.isArray(raw && raw.universalModifiers) ? raw.universalModifiers : [];
  const structuralKeywords = Array.isArray(raw && raw.structuralKeywords) ? raw.structuralKeywords : [];
  const timeUnits = Array.isArray(raw && raw.timeUnits) ? raw.timeUnits : [];
  const snmpValueKeywords = Array.isArray(raw && raw.snmpValueKeywords) ? raw.snmpValueKeywords : [];
  return {
    protocols,
    protocolMap,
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
   * Validates `doc` via WASM and updates its UTF-16 `DiagnosticCollection` entries, discarding
   * stale results if the document was edited or closed while `ensureWasm` resolved.
   * @param {vscode.TextDocument} doc
   */
  async function validateDocumentNow(doc) {
    if (!doc || doc.isClosed || doc.languageId !== 'frameassembly') return;
    const expectedVersion = doc.version;
    try {
      const wasm = await ensureWasm(context, outputChannel);
      if (doc.isClosed || doc.languageId !== 'frameassembly' || doc.version !== expectedVersion) {
        return;
      }
      const validateFn = wasm && (wasm.validateFrasm || wasm.validate_frasm);
      if (typeof validateFn !== 'function') {
        throw new Error('FrameAssembly WASM module does not export validateFrasm');
      }
      const rawDiags = validateFn(doc.getText()) || [];
      const vscDiags = rawDiags.map((d) => {
        const range = clampDiagnosticRange(doc, d);
        const message = d.help ? `${d.message}\nHelp: ${d.help}` : String(d.message || 'Validation error');
        const diag = new vscode.Diagnostic(range, message, vscode.DiagnosticSeverity.Error);
        diag.source = 'FrameAssembly';
        return diag;
      });
      diagnostics.set(doc.uri, vscDiags);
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

  for (const doc of vscode.workspace.textDocuments) validateDocumentNow(doc);

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(validateDocumentNow),
    vscode.workspace.onDidChangeTextDocument((e) => scheduleValidation(e.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      const timer = debounceTimers.get(key);
      if (timer) {
        clearTimeout(timer);
        debounceTimers.delete(key);
      }
      symbolCache.delete(key);
      diagnostics.delete(doc.uri);
    }),
    {
      dispose() {
        for (const t of debounceTimers.values()) clearTimeout(t);
        debounceTimers.clear();
        symbolCache.clear();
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
          if (syms.compile) {
            out.push(
              new vscode.DocumentSymbol(
                'compile',
                'capture output block',
                vscode.SymbolKind.Module,
                toSymbolRange(document, syms.compile.range),
                toSymbolRange(document, syms.compile.selectionRange)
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
            const macLabel = host.mac ? `MAC \`${host.mac}\`` : `Default MAC \`${host.derivedMac}\``;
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
            pushKw('ip', vscode.CompletionItemKind.Property, 'Host IPv4 or IPv6 address', '0');
            pushKw('mac', vscode.CompletionItemKind.Property, 'Host Ethernet MAC address', '0');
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
    __setWasmForTests,
  },
};
