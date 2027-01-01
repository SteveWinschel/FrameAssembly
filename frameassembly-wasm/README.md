# FrameAssembly WebAssembly Compiler (`frameassembly-wasm` v4.0.0)

[![Website & Playground](https://img.shields.io/badge/web%20app-frameassembly--lang.dev-0ea5e9.svg)](https://frameassembly-lang.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/SteveWinschel/FrameAssembly/blob/main/LICENSE)

[**Try in Browser (`frameassembly-lang.dev`)**](https://frameassembly-lang.dev/) • [**Building Locally**](#building-locally) • [**Initialization**](#initialization) • [**API Reference**](#api-reference)

`frameassembly-wasm` (`v4.0.0`) is the unified WebAssembly compiler, `.pcap`/`.pcapng`-to-`.frasm` decompiler, lazy paged packet-ladder inspector, virtual multi-module loader, language-metadata provider, and UTF-16 diagnostic engine powering [`frameassembly-lang.dev`](https://frameassembly-lang.dev/), `frameassembly-vscode`, and browser/Node.js integrations across **1,175 native L2-L7 protocols** (`221` L2, `138` L3, `8` L4, `808` L7). Browser guardrails retain `CompileLimits::WASM` (`100,000` frames / `256 MiB` wire output, `4 MiB` `.frasm` source, and `64 MiB` `reverse_pcap` input), while the native CLI (`cargo install frameassembly`) streams unlimited captures directly to disk. (FrameAssembly `.frasm` is unrelated to x86 Flat Assembler or FPGA FASM.)

## Client-Side `.frasm` to `.pcapng` Compilation

Compile `.frasm` code into `.pcap`/`.pcapng` bytes, inspect packet ladders, query symbol outlines, emit warning/error editor diagnostics, resolve virtual `import` maps, and reverse captures in memory:

```frameassembly
config {
    random {
        seed 42
    }
}

host client { ipv4 192.168.1.10 mac 00:11:22:33:44:55 }
host server { ipv4 192.0.2.53 mac aa:bb:cc:dd:ee:ff }

capture { dnslookup4(client, server, "example.com", 198.51.100.42) }
```

## Building Locally

```bash
wasm-pack build frameassembly-wasm --release --target web -- --locked
```

Emits `frameassembly-wasm/pkg/{frameassembly_wasm.js,frameassembly_wasm_bg.wasm,frameassembly_wasm.d.ts,package.json}` for [`frameassembly-lang.dev`](https://frameassembly-lang.dev/) and `frameassembly-vscode`.

## Initialization

Import the `.wasm` asset URL with `?url` (Vite, Webpack 5, Next.js) and initialize once via `await init({ module_or_path: wasmUrl })`:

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

## API Reference

All structured return values serialize as plain JavaScript objects (`serialize_maps_as_objects(true)`).

### `validate_frasm(source: string): IdeDiagnostic[]` / `validateFrasm`
Validates `.frasm` code (`4 MiB` cap `MAX_WASM_SOURCE_BYTES`) and returns 0-based UTF-16 spans (`\n`, `\r\n`, `\r` safe), `severity: "error" | "warning"`, optional `file`, and optional `help` quick-fix hints, or `[]` when clean:
```ts
interface IdeDiagnostic { start_line: number; start_col: number; end_line: number; end_col: number; severity: "error" | "warning"; file?: string; message: string; help?: string; }
```

### `validate_frasm_project(entryName, entrySrc, virtualFiles, allowLibrary)` / `validateFrasmProject`
Validates a multi-file virtual `.frasm` project (`Record<string, string>` module map; aggregate `4 MiB` limit) under `CompileLimits::WASM`, returning per-file diagnostics with `file` populated for linked-module errors/warnings. Pass `allowLibrary = true` to validate standalone module tabs with `0` `capture {}` blocks.

### `analyzeFrasmSymbols(source: string)` & `getFrasmLanguageData()`
Editor intelligence exports for IDEs and web playgrounds:
- `analyzeFrasmSymbols(source: string)` extracts `host` (`ip`/`ipv4`/`ipv6`, reporting `"random (<cidr>)"` / `"random (10.0.0.0/24)"` / `"random (fd00::/64)"` for random IPs, `"random (02:xx:xx:xx:xx:xx)"` for random MACs, `"alias -> <other_host>"` for MAC aliases, and main-file-first 0-based `derivedMac` numbering), `flow` (supporting 0-arg flows and all `15` optional parameter types incl. `protocol`, `duration`, `string`), and `capture` (`IdeSymbolAnalysis.capture`) declaration ranges in 0-based UTF-16 coordinates.
- `getFrasmLanguageData()` returns registry metadata for all 1,175 protocols (OSI layer, default transport/port, supported `transport` overrides, protocol modifiers, structural keywords, universal modifiers, duration units `ns`/`us`/`ms`/`s`/`m`/`h`/`d`) plus `preludeFlows: IdePreludeFlowInfo[]` (`name`, `module`, `signature`, `summary`) for all `16` automatic prelude flows.

### `inspect_frasm(source: string): PacketPreview[]` / `inspectFrasm`
Returns packet-ladder previews for valid `.frasm` code (`source_dest` and `summary` render both Ethernet II frames and `LINUX_SLL2` (`276`) MCTP `EID <src> -> EID <dst>` frames), or throws `Error` if invalid or over `4 MiB`:
```ts
interface PacketPreview { index: number; timestamp_ms: number; length: number; hex: string; source_dest: string; protocol: string; summary: string; }
```

### `inspect_frasm_paged(source, offset, limit, seed?)` / `inspectFrasmPaged`
Streams compilation under `CompileLimits::WASM` and lazily formats `hex` dumps and summaries strictly for `[offset, offset + limit)`, returning `{ totalPackets, previews }` (`seed?: bigint` provides an optional fallback PRNG seed when `config { random { seed ... } }` is omitted).

### `compile_frasm_to_pcap(source: string): Uint8Array` / `compileFrasmToPcap` & `compile_frasm_to_pcap_with_seed(source, seed?)`
Compiles `.frasm` code into a classic libpcap (`.pcap`) `Uint8Array` (single-linktype, `snaplen = 262144`; rejects mixed `ETHERNET` + MCTP `LINUX_SLL2` captures with a hint to use `.pcapng`). `compile_frasm_to_pcap_with_seed` (`compileFrasmToPcapWithSeed`) accepts an optional `bigint` fallback PRNG seed. Throws `Error` on failure or inputs over `4 MiB`.

### `compile_frasm_to_pcapng(source: string): Uint8Array` / `compileFrasm` & `compile_frasm_with_seed(source, seed?)`
Compiles `.frasm` code into a nanosecond `PCAPNG` `Uint8Array` (`IfTsResol = 9`, multi-IDB `LINUX_SLL2` `276` for `mctp`/`mctpc`/`pldm`/`spdm`/`nvmemi`, `NameResolutionBlock` host records, and per-frame `comment` options). `compile_frasm_with_seed` (`compileFrasmWithSeed`) accepts an optional `bigint` fallback PRNG seed. Throws `Error` on failure.

### `compile_frasm_project_to_pcapng` & `compile_frasm_project_to_pcap`
Multi-file virtual-project compilation helpers (`(entryName, entrySrc, virtualFiles, seed?)`; camelCase aliases `compileFrasmProjectToPcapng` and `compileFrasmProjectToPcap`) delegating to `frameassembly::linker::load_virtual_project` under `CompileLimits::WASM` and `MAX_WASM_SOURCE_BYTES`.

### `reverse_pcap(pcap_bytes: Uint8Array): ReversePcapResult` / `reversePcap`
Decompiles `.pcap` or `.pcapng` bytes (`64 MiB` cap `MAX_WASM_PCAP_BYTES`) into `.frasm` code (`host1`, `host2`, inline `capture` block) plus non-fatal container or `hexpayload` confidentiality warnings. Throws `{ success: false, error, message }` (`ReversePcapError`) on invalid or oversized captures:
```ts
interface ReversePcapResult { success: boolean; frasm: string; packetCount: number; hostCount: number; warnings: string[]; }
```

[Playground](https://frameassembly-lang.dev/) • [Learn](https://frameassembly-lang.dev/learn) • [Docs](https://frameassembly-lang.dev/docs) • [Use Cases](https://frameassembly-lang.dev/use-cases) • [GitHub](https://github.com/SteveWinschel/FrameAssembly)
