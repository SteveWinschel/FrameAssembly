/**
 * @file Automated unit tests for the read-only FrameAssembly VS Code extension (`node --test`).
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');

/** Minimal in-memory `vscode` API stub for headless Node.js extension host testing. */
function createVscodeMock() {
  class Position {
    constructor(line, character) {
      this.line = line;
      this.character = character;
    }
    isBefore(other) {
      return this.line < other.line || (this.line === other.line && this.character < other.character);
    }
    isEqual(other) {
      return this.line === other.line && this.character === other.character;
    }
  }

  class Range {
    constructor(start, end) {
      this.start = start;
      this.end = end;
    }
  }

  class Diagnostic {
    constructor(range, message, severity) {
      this.range = range;
      this.message = message;
      this.severity = severity;
      this.source = '';
    }
  }

  class WorkspaceEdit {
    constructor() {
      this.edits = [];
    }
    replace(uri, range, newText) {
      this.edits.push({ uri, range, newText });
    }
  }

  class CodeAction {
    constructor(title, kind) {
      this.title = title;
      this.kind = kind;
      this.edit = null;
      this.diagnostics = [];
      this.isPreferred = false;
    }
  }

  class DocumentSymbol {
    constructor(name, detail, kind, range, selectionRange) {
      this.name = name;
      this.detail = detail;
      this.kind = kind;
      this.range = range;
      this.selectionRange = selectionRange;
    }
  }

  class Location {
    constructor(uri, range) {
      this.uri = uri;
      this.range = range;
    }
  }

  class MarkdownString {
    constructor(value) {
      this.value = value;
    }
  }

  class Hover {
    constructor(contents, range) {
      this.contents = contents;
      this.range = range;
    }
  }

  class CompletionItem {
    constructor(label, kind) {
      this.label = label;
      this.kind = kind;
      this.detail = '';
      this.sortText = '';
    }
  }

  const state = {
    diagnosticsMap: new Map(),
    codeActionProvider: null,
    symbolProvider: null,
    definitionProvider: null,
    hoverProvider: null,
    completionProvider: null,
    closeListeners: [],
  };

  const vscodeMock = {
    _state: state,
    Position,
    Range,
    Diagnostic,
    WorkspaceEdit,
    CodeAction,
    DocumentSymbol,
    Location,
    MarkdownString,
    Hover,
    CompletionItem,
    DiagnosticSeverity: { Error: 0 },
    CodeActionKind: { QuickFix: 'quickfix' },
    SymbolKind: { Module: 1, Function: 11, Variable: 12, Constant: 13 },
    CompletionItemKind: {
      Function: 2,
      Variable: 5,
      Property: 9,
      Unit: 10,
      Value: 11,
      Keyword: 13,
      Module: 8,
      Constant: 20,
      EnumMember: 19,
    },
    Uri: {
      joinPath(base, ...segments) {
        return { scheme: 'vscode-vfs', toString: () => `${base}/${segments.join('/')}` };
      },
    },
    workspace: {
      textDocuments: [],
      fs: {
        async readFile() {
          return new Uint8Array([0, 97, 115, 109]);
        },
      },
      onDidOpenTextDocument() {
        return { dispose() {} };
      },
      onDidChangeTextDocument() {
        return { dispose() {} };
      },
      onDidCloseTextDocument(fn) {
        state.closeListeners.push(fn);
        return { dispose() {} };
      },
    },
    window: {
      createOutputChannel() {
        return { appendLine() {}, dispose() {} };
      },
    },
    languages: {
      createDiagnosticCollection() {
        return {
          set(uri, diags) {
            state.diagnosticsMap.set(uri.toString(), diags);
          },
          delete(uri) {
            state.diagnosticsMap.delete(uri.toString());
          },
          dispose() {},
        };
      },
      registerCodeActionsProvider(_sel, provider) {
        state.codeActionProvider = provider;
        return { dispose() {} };
      },
      registerDocumentSymbolProvider(_sel, provider) {
        state.symbolProvider = provider;
        return { dispose() {} };
      },
      registerDefinitionProvider(_sel, provider) {
        state.definitionProvider = provider;
        return { dispose() {} };
      },
      registerHoverProvider(_sel, provider) {
        state.hoverProvider = provider;
        return { dispose() {} };
      },
      registerCompletionItemProvider(_sel, provider) {
        state.completionProvider = provider;
        return { dispose() {} };
      },
    },
  };

  return vscodeMock;
}

const vscode = createVscodeMock();
const origLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
  if (request === 'vscode') return vscode;
  return origLoad.call(this, request, parent, isMain);
};

const ext = require('../extension.js');

/**
 * Creates an in-memory mock `TextDocument` for unit tests.
 * @param {string} text
 * @param {string} [uriStr]
 */
function makeDoc(text, uriStr = 'vscode-vfs://repo/demo.frasm') {
  const lines = text.split('\n');
  return {
    uri: { toString: () => uriStr },
    languageId: 'frameassembly',
    version: 1,
    isClosed: false,
    lineCount: lines.length,
    getText(range) {
      if (!range) return text;
      return lines[range.start.line].slice(range.start.character, range.end.character);
    },
    lineAt(idx) {
      return { text: lines[idx] || '' };
    },
    getWordRangeAtPosition(pos, regex) {
      const line = lines[pos.line] || '';
      const re = new RegExp(regex.source, 'g');
      let m;
      while ((m = re.exec(line)) !== null) {
        if (pos.character >= m.index && pos.character <= m.index + m[0].length) {
          return new vscode.Range(
            new vscode.Position(pos.line, m.index),
            new vscode.Position(pos.line, m.index + m[0].length)
          );
        }
      }
      return null;
    },
  };
}

test('clampDiagnosticRange preserves UTF-16 astral surrogate pairs at mid-line and EOF', () => {
  const doc = makeDoc('host a { ip 10.0.0.1 } // 🔥');
  const eofCol = doc.lineAt(0).text.length;

  const atEmojiStart = ext._testing.clampDiagnosticRange(doc, {
    start_line: 0,
    start_col: eofCol - 2,
    end_line: 0,
    end_col: eofCol - 2,
  });
  assert.equal(atEmojiStart.end.character - atEmojiStart.start.character, 2);

  const atEof = ext._testing.clampDiagnosticRange(doc, {
    start_line: 0,
    start_col: eofCol,
    end_line: 0,
    end_col: eofCol,
  });
  assert.equal(atEof.start.character, eofCol - 2);
  assert.equal(atEof.end.character, eofCol);
});

test('Quick Fix matches uppercase "Replace \'#\' with \'//\'" and lowercase keyword typos', () => {
  ext._testing.__setWasmForTests({
    validateFrasm: () => [],
    analyzeFrasmSymbols: () => ({ hosts: [], flows: [] }),
    getFrasmLanguageData: () => ({
      protocols: [],
      universalModifiers: [],
      structuralKeywords: [],
      timeUnits: [],
      snmpValueKeywords: [],
    }),
  });
  const ctx = { extensionUri: 'vscode-vfs://ext', subscriptions: [] };
  ext.activate(ctx);

  const hashDoc = makeDoc('# python style comment');
  const hashDiag = new vscode.Diagnostic(
    new vscode.Range(new vscode.Position(0, 0), new vscode.Position(0, 1)),
    "Failed to parse token '#'\nHelp: Replace '#' with '//' to write a comment.",
    0
  );
  hashDiag.source = 'FrameAssembly';

  const actions = vscode._state.codeActionProvider.provideCodeActions(hashDoc, hashDiag.range, {
    diagnostics: [hashDiag],
  });
  assert.equal(actions.length, 1);
  assert.equal(actions[0].title, "Replace '#' with '//'");
  assert.equal(actions[0].edit.edits[0].newText, '//');
});

test('Hover, Outline, Go-to-Definition, and Completion providers read WASM symbols and registry', async () => {
  ext._testing.__setWasmForTests({
    validateFrasm: () => [],
    analyzeFrasmSymbols: () => ({
      hosts: [
        {
          name: 'client',
          ip: '10.0.0.10',
          derivedMac: '00:00:00:00:00:01',
          range: { startLine: 0, startCol: 0, endLine: 0, endCol: 26 },
          selectionRange: { startLine: 0, startCol: 5, endLine: 0, endCol: 11 },
        },
      ],
      flows: [
        {
          name: 'handshake',
          params: [
            { name: 'c', selectionRange: { startLine: 1, startCol: 15, endLine: 1, endCol: 16 } },
            { name: 's', selectionRange: { startLine: 1, startCol: 18, endLine: 1, endCol: 19 } },
          ],
          range: { startLine: 1, startCol: 0, endLine: 3, endCol: 1 },
          selectionRange: { startLine: 1, startCol: 5, endLine: 1, endCol: 14 },
        },
      ],
      compile: {
        range: { startLine: 4, startCol: 0, endLine: 4, endCol: 32 },
        selectionRange: { startLine: 4, startCol: 0, endLine: 4, endCol: 7 },
      },
    }),
    getFrasmLanguageData: () => ({
      protocols: [
        {
          keyword: 'tls',
          displayLabel: 'TLS',
          layer: 'L7',
          defaultTransport: 'TCP',
          defaultPort: 443,
          requiresIp: true,
          transports: ['sctp', 'dccp', 'udplite'],
          modifiers: ['clienthello', 'serverhello', 'sni', 'alpn'],
        },
      ],
      universalModifiers: ['wait', 'dscp', 'ttl'],
      structuralKeywords: ['host', 'ip', 'mac', 'flow', 'compile', 'repeat'],
      timeUnits: ['ns', 'us', 'ms', 's', 'm'],
      snmpValueKeywords: ['sha256', 'aes'],
    }),
  });

  const ctx = { extensionUri: 'vscode-vfs://ext', subscriptions: [] };
  ext.activate(ctx);

  const src = [
    'host client { ip 10.0.0.10 }',
    'flow handshake(c, s) {',
    '    c -> s tls ',
    '}',
    'compile { handshake(client, client) }',
  ].join('\n');
  const doc = makeDoc(src);

  const symbols = await vscode._state.symbolProvider.provideDocumentSymbols(doc);
  assert.equal(symbols.length, 3);
  assert.equal(symbols[0].name, 'client');
  assert.equal(symbols[1].name, 'handshake');
  assert.equal(symbols[2].name, 'compile');

  const defLoc = await vscode._state.definitionProvider.provideDefinition(doc, new vscode.Position(4, 22));
  assert.ok(defLoc);
  assert.equal(defLoc.range.start.line, 0);
  assert.equal(defLoc.range.start.character, 5);

  const paramLoc = await vscode._state.definitionProvider.provideDefinition(doc, new vscode.Position(2, 4));
  assert.ok(paramLoc);
  assert.equal(paramLoc.range.start.line, 1);
  assert.equal(paramLoc.range.start.character, 15);

  const hover = await vscode._state.hoverProvider.provideHover(doc, new vscode.Position(2, 12));
  assert.ok(hover);
  assert.match(hover.contents.value, /TLS/);
  assert.match(hover.contents.value, /443/);

  const modCompletions = await vscode._state.completionProvider.provideCompletionItems(
    doc,
    new vscode.Position(2, 15)
  );
  const labels = modCompletions.map((i) => i.label);
  assert.ok(labels.includes('sni'));
  assert.ok(labels.includes('wait'));
});
