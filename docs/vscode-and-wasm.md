---
title: "VS Code & WebAssembly"
description: "Use the FrameAssembly VS Code extension and embed the frameassembly-wasm v4.0.0 WebAssembly compiler, inspector, and decompiler in browser apps."
---

FrameAssembly runs the same `v4.0.0` parser, validator, compiler, and decompiler inside VS Code and the browser via `frameassembly-wasm` — read-only, in memory, and offline (retaining browser guardrails of `4 MiB` `.frasm` source, `64 MiB` `reverse_pcap` input, `100,000` frames, and `256 MiB` wire output ceiling, versus unlimited streaming on the native CLI).

## VS Code Extension (`SteveWinschel.frameassembly-vscode`)

Install from the Marketplace:

```bash
code --install-extension SteveWinschel.frameassembly-vscode
```

What you get:

- **Syntax highlighting & snippets:** Highlights `.frasm` files and fenced `frameassembly` / `frasm` blocks inside Markdown runbooks (`source.frameassembly`, `text/vnd.frameassembly`), configures `//` comments and hyphen-aware identifiers (`fw-dmz-01`), and adds snippets for `host`, `flow`, `compile`, and `repeat`.
- **Live WebAssembly linting, warnings & Quick Fixes:** Checks code in memory as you type for unknown keywords, modifier arity mistakes, out-of-range fields, mixed IPv4/IPv6 endpoints, missing hosts, and deprecated stateful TCP/SCTP `repeat` blocks (yellow warning squiggles via `IdeDiagnostic.severity`). Press `Ctrl+.` / `Cmd+.` for 1-click fixes (such as `replace 'repeat' with 'iterate'`, `loop` → `iterate`, `swoop` → `sweep`, `..=` → `..`, or `inner_vlan` → `innervlan`).
- **Multi-file `import` & standalone libraries:** Resolves open workspace and dirty buffers across flat `import "<path.frasm>"` graphs with reverse-dependency re-validation, supports standalone library files with `0` `compile {}` blocks, and surfaces imported errors on the importer's `import "<path>"` span without cross-file Quick Fixes.
- **Hover, Outline, Go-to-Definition & Completions:** Displays protocol layer, default transport/port, and valid modifiers on hover; builds the Document Outline for `host`, `flow`, and `compile` blocks; jumps to definitions with `F12`; and suggests context-aware keywords.
- **Restricted Mode & web editors:** Never writes files, spawns shell processes, or opens network sockets — works in VS Code Restricted Mode, `vscode.dev` / `github.dev`, VSCodium, Cursor, Windsurf, and Antigravity.

## WebAssembly Engine (`frameassembly-wasm` v4.0.0)

`frameassembly-wasm` powers [frameassembly-lang.dev](https://frameassembly-lang.dev/) and the VS Code extension across all `1,175` native L2–L7 protocols.

### Build Locally

```bash
wasm-pack build frameassembly-wasm --release --target web -- --locked
```

This outputs `frameassembly-wasm/pkg/` with the JS loader, `.wasm` binary, TypeScript declarations, and `package.json`.

### Initialize & Compile in TypeScript

Import the `.wasm` asset URL with `?url` so Vite, Webpack 5, or Next.js serves it properly, then pass `{ module_or_path: wasmUrl }` to `init`:

```ts
import init, {
  validate_frasm,
  inspect_frasm,
  compile_frasm_to_pcap,
  compile_frasm_to_pcapng,
  reverse_pcap,
  analyzeFrasmSymbols,
  getFrasmLanguageData,
  type IdeDiagnostic,
  type PacketPreview,
  type ReversePcapResult,
} from "./pkg/frameassembly_wasm.js";
import wasmUrl from "./pkg/frameassembly_wasm_bg.wasm?url";

await init({ module_or_path: wasmUrl });

export function runFrameAssembly(source: string): {
  diagnostics: IdeDiagnostic[];
  previews?: PacketPreview[];
  pcap?: Uint8Array;
  pcapng?: Uint8Array;
  reversed?: ReversePcapResult;
} {
  const diagnostics = validate_frasm(source);
  if (diagnostics.length > 0) return { diagnostics };
  const previews = inspect_frasm(source);
  const pcap = compile_frasm_to_pcap(source);
  const pcapng = compile_frasm_to_pcapng(source);
  const reversed = reverse_pcap(pcapng);
  return { diagnostics, previews, pcap, pcapng, reversed };
}
```

### Public JS/TS Exports

| Function | Return / Limits |
| :--- | :--- |
| `validate_frasm(source)` / `validateFrasm` | `IdeDiagnostic[]` with 0-based UTF-16 spans (`start_line`, `start_col`, `end_line`, `end_col`, `severity: "error" \| "warning"`, `message`, optional `help`). `4 MiB` input limit. |
| `analyzeFrasmSymbols(source)` | `config`, `host` (incl. `derived_mac` with main-first numbering), `flow`, and `compile` declaration ranges and identifier references in 0-based UTF-16 coordinates. |
| `getFrasmLanguageData()` | Registry metadata across all `1,175` protocols (OSI layer, default transport/port, overrides, modifiers, keywords, duration units, stdlib modules). |
| `inspect_frasm(source)` / `inspectFrasm` | `PacketPreview[]` (`index`, `timestamp_ms`, `length`, `hex`, `source_dest`, `protocol`, `summary`) across Ethernet II and `LINUX_SLL2` (`276`) MCTP frames; `100,000` frames / `256 MiB` ceiling. |
| `inspectFrasmPaged(source, offset, limit, seed?)` | Paged inspection returning lazy hex slices without materializing full captures into JS memory; accepts optional WebCrypto `seed` (`0` deterministic fallback if omitted). |
| `compile_frasm_to_pcap(source)` / `compileFrasmToPcap` | Classic single-linktype libpcap `Uint8Array` (`snaplen = 262144`; rejects mixed Ethernet + `LINUX_SLL2` MCTP captures with a hint to use `.pcapng`). `4 MiB` input / `100,000` frames / `256 MiB` wire limits. |
| `compile_frasm_to_pcapng(source)` / `compileFrasm` | Nanosecond `PCAPNG` `Uint8Array` (`IfTsResol = 9`, multi-IDB `LINUX_SLL2` `276` for MCTP, `NameResolutionBlock` records for custom host names, and EPB `comment` options). Supports virtual-file import map & optional WebCrypto `seed`. |
| `reverse_pcap(bytes)` / `reversePcap` | `ReversePcapResult` (`success`, `frasm`, `packetCount`, `hostCount`, `warnings`); `64 MiB` capture limit / `100,000` frames. Throws `{ success: false, error, message }` on failure. |

## Compilable WASM Test Snippet

```frameassembly
host client { ip 192.168.1.10 mac 00:11:22:33:44:55 }
host server { ip 192.0.2.53 mac aa:bb:cc:dd:ee:ff }

flow dns_query(c, s) {
    c -> s dns query txid 0x1234 qname "example.com" qtype "a" wait 1ms
    c <- s dns response txid 0x1234 qname "example.com" qtype "a" rdata 198.51.100.42
}

compile { dns_query(client, server) }
```
