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
    openListeners: [],
    changeListeners: [],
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
    DiagnosticSeverity: { Error: 0, Warning: 1 },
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
      onDidOpenTextDocument(fn) {
        state.openListeners.push(fn);
        return { dispose() {} };
      },
      onDidChangeTextDocument(fn) {
        state.changeListeners.push(fn);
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

test('Hover, Outline, Go-to-Definition, and Completion providers read WASM symbols, preludeFlows, and registry', async () => {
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
        {
          name: 'scanner',
          ip: 'random (198.51.100.0/24)',
          mac: 'random',
          derivedMac: 'random (02:xx:xx:xx:xx:xx)',
          range: { startLine: 1, startCol: 0, endLine: 1, endCol: 50 },
          selectionRange: { startLine: 1, startCol: 5, endLine: 1, endCol: 12 },
        },
        {
          name: 'relay',
          ip: 'random (10.0.0.0/24)',
          mac: 'scanner',
          derivedMac: 'alias -> scanner',
          range: { startLine: 2, startCol: 0, endLine: 2, endCol: 35 },
          selectionRange: { startLine: 2, startCol: 5, endLine: 2, endCol: 10 },
        },
      ],
      flows: [
        {
          name: 'handshake',
          params: [
            { name: 'c', selectionRange: { startLine: 3, startCol: 15, endLine: 3, endCol: 16 } },
            { name: 's', selectionRange: { startLine: 3, startCol: 18, endLine: 3, endCol: 19 } },
          ],
          range: { startLine: 3, startCol: 0, endLine: 5, endCol: 1 },
          selectionRange: { startLine: 3, startCol: 5, endLine: 3, endCol: 14 },
        },
      ],
      capture: {
        range: { startLine: 6, startCol: 0, endLine: 6, endCol: 42 },
        selectionRange: { startLine: 6, startCol: 0, endLine: 6, endCol: 7 },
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
      preludeFlows: [
        {
          name: 'ping',
          module: 'stdlib/icmp.frasm',
          signature: 'ping(c, s)',
          summary: 'Unified dual-stack ICMPv4/ICMPv6 echo request and reply.',
        },
        {
          name: 'tcpreset',
          module: 'stdlib/tcp.frasm',
          signature: 'tcpreset(a, b, port sport, port dport)',
          summary: 'Tears down a TCP connection with RST-ACK.',
        },
      ],
      universalModifiers: ['wait', 'dscp', 'ttl'],
      structuralKeywords: ['config', 'host', 'ip', 'mac', 'flow', 'capture', 'copies', 'iterations'],
      timeUnits: ['ns', 'us', 'ms', 's', 'm', 'h', 'd'],
      snmpValueKeywords: ['sha256', 'aes'],
    }),
  });

  const ctx = { extensionUri: 'vscode-vfs://ext', subscriptions: [] };
  ext.activate(ctx);

  const src = [
    'host client { ip 10.0.0.10 }',
    'host scanner { ip random 198.51.100.0/24 mac random }',
    'host relay { ip random mac scanner }',
    'flow handshake(c, s) {',
    '    c -> s tls ',
    '}',
    'capture { handshake(client, client) ping(scanner, relay) }',
  ].join('\n');
  const doc = makeDoc(src);

  const symbols = await vscode._state.symbolProvider.provideDocumentSymbols(doc);
  assert.equal(symbols.length, 5);
  assert.equal(symbols[0].name, 'client');
  assert.equal(symbols[1].name, 'scanner');
  assert.equal(symbols[2].name, 'relay');
  assert.equal(symbols[3].name, 'handshake');
  assert.equal(symbols[4].name, 'capture');

  const defLoc = await vscode._state.definitionProvider.provideDefinition(doc, new vscode.Position(6, 22));
  assert.ok(defLoc);
  assert.equal(defLoc.range.start.line, 0);
  assert.equal(defLoc.range.start.character, 5);

  const paramLoc = await vscode._state.definitionProvider.provideDefinition(doc, new vscode.Position(4, 4));
  assert.ok(paramLoc);
  assert.equal(paramLoc.range.start.line, 3);
  assert.equal(paramLoc.range.start.character, 15);

  const tlsHover = await vscode._state.hoverProvider.provideHover(doc, new vscode.Position(4, 12));
  assert.ok(tlsHover);
  assert.match(tlsHover.contents.value, /TLS/);
  assert.match(tlsHover.contents.value, /443/);

  const scannerHover = await vscode._state.hoverProvider.provideHover(doc, new vscode.Position(1, 7));
  assert.ok(scannerHover);
  assert.match(scannerHover.contents.value, /random \(198\.51\.100\.0\/24\)/);
  assert.match(scannerHover.contents.value, /random \(02:xx:xx:xx:xx:xx\)/);

  const relayHover = await vscode._state.hoverProvider.provideHover(doc, new vscode.Position(2, 7));
  assert.ok(relayHover);
  assert.match(relayHover.contents.value, /random \(10\.0\.0\.0\/24\)/);
  assert.match(relayHover.contents.value, /alias -> scanner/);

  const pingHover = await vscode._state.hoverProvider.provideHover(doc, new vscode.Position(6, 38));
  assert.ok(pingHover);
  assert.match(pingHover.contents.value, /ping\(c, s\)/);
  assert.match(pingHover.contents.value, /stdlib\/icmp\.frasm/);

  const modCompletions = await vscode._state.completionProvider.provideCompletionItems(
    doc,
    new vscode.Position(4, 15)
  );
  const labels = modCompletions.map((i) => i.label);
  assert.ok(labels.includes('sni'));
  assert.ok(labels.includes('wait'));

  const generalCompletions = await vscode._state.completionProvider.provideCompletionItems(
    doc,
    new vscode.Position(6, 10)
  );
  const generalLabels = generalCompletions.map((i) => i.label);
  assert.ok(generalLabels.includes('ping'));
  assert.ok(generalLabels.includes('tcpreset'));
  assert.ok(generalLabels.includes('capture'));
});

test('severity warning maps to DiagnosticSeverity.Warning and retains local Quick Fix', () => {
  const doc = makeDoc('capture {\n    repeat 2 {\n        a -> b tcp syn\n    }\n}');
  const built = ext._testing.buildVscodeDiagnostics(
    doc,
    [
      {
        start_line: 1,
        start_col: 4,
        end_line: 1,
        end_col: 10,
        severity: 'warning',
        message: 'deprecated keyword repeat',
        help: "Use replace 'repeat' with 'copies' for exact clones.",
      },
      {
        start_line: 2,
        start_col: 8,
        end_line: 2,
        end_col: 9,
        severity: 'error',
        message: 'Undefined host a',
      },
    ],
    { entryName: 'main.frasm', entryImports: [] }
  );

  assert.equal(built.length, 2);
  assert.equal(built[0].severity, vscode.DiagnosticSeverity.Warning);
  assert.equal(built[1].severity, vscode.DiagnosticSeverity.Error);

  const actions = vscode._state.codeActionProvider.provideCodeActions(doc, built[0].range, {
    diagnostics: [built[0]],
  });
  assert.equal(actions.length, 1);
  assert.equal(actions[0].title, "Replace 'repeat' with 'copies'");
  assert.equal(actions[0].edit.edits[0].newText, 'copies');
});

test('cross-file diagnostics target the config.modules span, prefix file:line:col, and strip Quick Fixes', () => {
  const entryText = [
    'config {',
    '    modules {',
    '        labhosts',
    '        "shared/attacks"',
    '    }',
    '}',
    'capture { client -> server icmp }',
  ].join('\n');
  const entryDoc = makeDoc(entryText, 'vscode-vfs://repo/main.frasm');
  const parsed = ext._testing.scanDocumentStructure(entryText);
  assert.equal(parsed.modules.length, 2);
  assert.equal(parsed.modules[0].path, 'labhosts');
  assert.equal(parsed.modules[1].path, 'shared/attacks');
  assert.equal(parsed.hasCapture, true);

  const parentImportKey = new Map([['shared/deep.frasm', 'shared/attacks.frasm']]);
  const built = ext._testing.buildVscodeDiagnostics(
    entryDoc,
    [
      {
        file: 'labhosts.frasm',
        start_line: 2,
        start_col: 4,
        end_line: 2,
        end_col: 16,
        severity: 'error',
        message: 'Unknown keyword ECHO_REQUEST',
        help: "Try replace 'ECHO_REQUEST' with 'echorequest' instead.",
      },
      {
        file: 'shared/deep.frasm',
        start_line: 0,
        start_col: 0,
        end_line: 0,
        end_col: 4,
        severity: 'warning',
        message: 'deprecated keyword repeat',
        help: "replace 'repeat' with 'copies'",
      },
    ],
    { entryName: 'main.frasm', entryImports: parsed.modules, parentImportKey }
  );

  assert.equal(built.length, 2);
  assert.equal(built[0].range.start.line, 2);
  assert.equal(built[0].range.start.character, 8);
  assert.equal(built[0].range.end.character, 16);
  assert.match(built[0].message, /^labhosts\.frasm:3:5: /);
  assert.doesNotMatch(built[0].message, /replace '[^']+' with '[^']+'/i);
  assert.equal(built[0].code, 'cross-file');

  assert.equal(built[1].range.start.line, 3);
  assert.equal(built[1].severity, vscode.DiagnosticSeverity.Warning);
  assert.match(built[1].message, /^shared\/deep\.frasm:1:1: /);
  assert.doesNotMatch(built[1].message, /replace '[^']+' with '[^']+'/i);

  const actions = vscode._state.codeActionProvider.provideCodeActions(entryDoc, built[0].range, {
    diagnostics: built,
  });
  assert.equal(actions.length, 0);
});

test('collectVirtualProject resolves config.modules with implicit .frasm, dirty buffers, and reverse-deps', async () => {
  const mainDoc = makeDoc(
    'config {\n    modules {\n        "lab/hosts"\n    }\n}\ncapture { client -> client icmp }',
    'vscode-vfs://repo/main.frasm'
  );
  const dirtyHostsDoc = makeDoc(
    'host client { ipv4 10.0.0.99 }',
    'vscode-vfs://repo/lab/hosts.frasm'
  );
  const calls = [];
  const prevReadFile = vscode.workspace.fs.readFile;
  const prevDocs = vscode.workspace.textDocuments;
  vscode.workspace.textDocuments = [mainDoc, dirtyHostsDoc];
  vscode.workspace.fs.readFile = async (uri) => {
    const uriStr = uri.toString();
    if (uriStr.endsWith('lab/hosts.frasm')) {
      return new TextEncoder().encode('host client { ipv4 10.0.0.1 }');
    }
    throw new Error(`unexpected read: ${uriStr}`);
  };

  try {
    const proj = await ext._testing.collectVirtualProject(mainDoc, vscode.workspace);
    assert.equal(proj.virtualFiles['lab/hosts.frasm'], 'host client { ipv4 10.0.0.99 }');
    assert.equal(proj.hasCapture, true);

    ext._testing.__setWasmForTests({
      validateFrasmProject(entryName, entrySrc, virtualFiles, allowLibrary) {
        calls.push({ entryName, entrySrc, virtualFiles, allowLibrary });
        return [];
      },
      analyzeFrasmSymbols: () => ({ hosts: [], flows: [] }),
      getFrasmLanguageData: () => ({
        protocols: [],
        preludeFlows: [],
        universalModifiers: [],
        structuralKeywords: [],
        timeUnits: [],
        snmpValueKeywords: [],
      }),
    });

    const ctx = { extensionUri: 'vscode-vfs://ext', subscriptions: [] };
    ext.activate(ctx);
    await new Promise((r) => setTimeout(r, 20));

    const libCall = calls.find((c) => c.entryName === 'hosts.frasm');
    assert.ok(libCall);
    assert.equal(libCall.allowLibrary, true);

    const mainCall = calls.find((c) => c.entryName === 'main.frasm');
    assert.ok(mainCall);
    assert.equal(mainCall.allowLibrary, false);
    assert.equal(mainCall.virtualFiles['lab/hosts.frasm'], 'host client { ipv4 10.0.0.99 }');

    // Editing/opening the linked module tab triggers re-validation of main.frasm.
    const beforeCount = calls.filter((c) => c.entryName === 'main.frasm').length;
    const updatedLib = makeDoc(
      'host client { ipv4 10.0.0.200 }',
      'vscode-vfs://repo/lab/hosts.frasm'
    );
    vscode.workspace.textDocuments = [mainDoc, updatedLib];
    for (const listener of vscode._state.openListeners) listener(updatedLib);
    await new Promise((r) => setTimeout(r, 20));
    const afterMainCalls = calls.filter((c) => c.entryName === 'main.frasm');
    assert.ok(afterMainCalls.length > beforeCount);
    assert.equal(
      afterMainCalls[afterMainCalls.length - 1].virtualFiles['lab/hosts.frasm'],
      'host client { ipv4 10.0.0.200 }'
    );
  } finally {
    vscode.workspace.fs.readFile = prevReadFile;
    vscode.workspace.textDocuments = prevDocs;
    vscode._state.openListeners.length = 0;
  }
});

test('TextMate grammar and snippets support v4.0.0 keywords, 16 prelude flows, h/d units, and IPv6 range boundaries', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const grammar = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'syntaxes', 'frameassembly.tmLanguage.json'), 'utf8')
  );
  const snippets = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'snippets', 'frameassembly.json'), 'utf8')
  );

  const ipv6Pat = grammar.repository.numbers.patterns.find(
    (p) => p.name === 'constant.numeric.ipv6.frameassembly'
  );
  assert.ok(ipv6Pat);
  const ipv6Re = new RegExp(ipv6Pat.match, 'g');
  assert.deepEqual('2001:db8::1..2001:db8::5'.match(ipv6Re), ['2001:db8::1', '2001:db8::5']);
  assert.deepEqual('::1..::5'.match(ipv6Re), ['::1', '::5']);
  assert.deepEqual('::ffff:192.0.2.1'.match(ipv6Re), ['::ffff:192.0.2.1']);
  assert.deepEqual('2001:db8::/32'.match(ipv6Re), ['2001:db8::']);

  const durPat = grammar.repository.numbers.patterns.find(
    (p) => p.name === 'constant.numeric.duration.frameassembly'
  );
  assert.ok(durPat);
  const durRe = new RegExp(durPat.match, 'g');
  assert.deepEqual('10ms 5s 2h 1d 500ns 25us 3m'.match(durRe), ['10ms', '5s', '2h', '1d', '500ns', '25us', '3m']);

  const opRe = new RegExp(grammar.repository.operators.match, 'g');
  assert.deepEqual('a -> b 1..5 10.0.0.0/24'.match(opRe), ['->', '..', '/']);

  const kwText = grammar.repository.keywords.patterns.map((p) => p.match).join(' ');
  const kwTokens = new Set(
    grammar.repository.keywords.patterns.flatMap((p) => {
      const m = /\(\?:([^)]+)\)/.exec(p.match);
      return m ? m[1].split('|') : [];
    })
  );
  for (const kw of [
    'config', 'host', 'flow', 'capture', 'copies', 'iterations', 'modules', 'defaults',
    'random', 'typing', 'mtu', 'capturestart', 'implicit', 'explicit', 'packet', 'session',
    'protocol', 'duration', 'string', 'ipv4', 'ipv6', 'cidr', 'netmask', 'hex', 'h', 'd',
  ]) {
    assert.ok(kwTokens.has(kw), `missing keyword in tmLanguage: ${kw}`);
  }
  for (const stale of [
    'compile', 'repeat', 'iterate', 'sweep', 'implicitsweep', 'maxmtu',
    'randomseed', 'randomip', 'randomwait', 'randompayloadlength',
    'defaultwait', 'defaultttl', 'defaultsrcport', 'defaultwindow', 'defaultipid',
    'perhost', 'perconnection', 'perpacket', 'static', 'use', 'std', 'import',
  ]) {
    assert.ok(!kwTokens.has(stale), `obsolete keyword remained in tmLanguage: ${stale}`);
  }
  assert.ok(kwText.includes('capture'));

  const stdlibMatch = /\(\?:([^)]+)\)/.exec(grammar.repository.stdlib.match);
  const stdlibTokens = new Set(stdlibMatch ? stdlibMatch[1].split('|') : []);
  assert.equal(stdlibTokens.size, 16);
  for (const fn of [
    'arpresolve', 'dhcpdora', 'dhcpsarr', 'dnslookup4', 'dnslookup6',
    'ndpresolve', 'ping', 'quichandshake', 'sctpclose', 'sctphandshake',
    'sshhandshake', 'tcpclose', 'tcphandshake', 'tcpreset', 'tcpsend', 'tlshandshake',
  ]) {
    assert.ok(stdlibTokens.has(fn), `missing prelude flow: ${fn}`);
  }
  assert.ok(!stdlibTokens.has('ping4'));
  assert.ok(!stdlibTokens.has('ping6'));

  assert.deepEqual(Object.keys(snippets), [
    'Config Block',
    'Host Declaration',
    'Flow Definition',
    'Capture Block',
    'Copies Block',
    'Iterations Block',
  ]);
  assert.match(snippets['Copies Block'].description, /exact byte-identical copies/i);
});

test('entryNameFromUri preserves stdlib/<name>.frasm only for built-in stdlib modules', () => {
  assert.equal(
    ext._testing.entryNameFromUri('file:///workspace/stdlib/tcp.frasm'),
    'stdlib/tcp.frasm'
  );
  assert.equal(
    ext._testing.entryNameFromUri('vscode-vfs://repo/stdlib/dns.frasm'),
    'stdlib/dns.frasm'
  );
  assert.equal(
    ext._testing.entryNameFromUri('file:///workspace/app/tcp.frasm'),
    'tcp.frasm'
  );
  assert.equal(
    ext._testing.entryNameFromUri('file:///workspace/stdlib/custom.frasm'),
    'custom.frasm'
  );
});
