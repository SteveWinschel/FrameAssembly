---
title: "CLI Reference"
description: "Complete FrameAssembly v3.9.1 CLI reference: root default compile, 3 action subcommands, file-based I/O rules, -o/--output, reverse -c/--confidential, and safety guards."
---

FrameAssembly `v3.9.1` keeps its CLI deliberately lean and **strictly file-based**: compiling `.frasm` code is the default root command, paired with **3 action subcommands** (`show`, `reverse`, `update`) and built-in `-h` / `--help` and `-V` / `--version` flags.

There are **zero** `stdin`/`stdout` (`-`) shell pipes (`cat a.frasm | frameassembly` and `-o -` do not exist), no `compile`, `confidential`, `help`, or `version` subcommands, and no `-q`, `--quiet`, `-v`, `--verbose`, `--color`, or `--json` flags.

## Command Summary

| Command | Purpose |
| :--- | :--- |
| `frameassembly <INPUT.frasm> [OUTPUT.pcap] [-o\|--output <FILE>]` | Default root compile (positional `[OUTPUT.pcap]` and `-o`/`--output <FILE>` are mutually exclusive). Writes `<input_stem>.pcap` by default (use `.pcapng` when mixing Ethernet with `LINUX_SLL2` MCTP frames). |
| `frameassembly show <INPUT>` | Validates a `.frasm` file or reads a `.pcap`/`.pcapng` capture from disk and prints a relative-timestamp packet ladder to `stdout` without writing files. |
| `frameassembly reverse [-c\|--confidential] <INPUT.pcap> [OUTPUT.frasm] [-o\|--output <FILE>]` | Decompiles a `.pcap`/`.pcapng` capture back into `.frasm` code (positional `[OUTPUT.frasm]` and `-o`/`--output <FILE>` are mutually exclusive). Defaults to `<input_stem>.frasm`. |
| `frameassembly update` | Self-updates via Cargo (if installed with Cargo) or SHA-256 verified GitHub Release archive. |

## Global & Command Flags

- `-h`, `--help` — Built-in help flag on the root command and on every subcommand (`frameassembly show -h`, `frameassembly reverse --help`).
- `-V`, `--version` — Built-in version flag on the root command and propagated to subcommands (`frameassembly -V`, `frameassembly reverse -V`).
- `-o <FILE>`, `--output <FILE>` — Supported on root compile and `reverse` only. **Mutually exclusive** with the positional `[OUTPUT]` argument (combining both exits with code `2`). Accepts `--output=<FILE>` and `-o<FILE>` as well.
- `-c`, `--confidential` — Supported on `reverse` only. Requires an interactive terminal (TTY) on both `stdin` and `stderr`, scans 5 confidential categories, prompts `[Y/n]` per non-zero category, and writes auditable `.frasm`.

## Common Invocations

```bash
frameassembly demo.frasm                           # writes classic libpcap demo.pcap
frameassembly demo.frasm -o custom.pcapng          # writes nanosecond PCAPNG
frameassembly demo.frasm custom.pcapng             # equivalent positional output (never combine with -o)
frameassembly show demo.frasm                      # validates & prints packet ladder (zero disk writes)
frameassembly show capture.pcapng                  # inspects existing capture ladder
frameassembly reverse capture.pcap                 # writes capture.frasm
frameassembly reverse capture.pcap -o out.frasm    # explicit output via -o
frameassembly reverse capture.pcap out.frasm       # equivalent positional output
frameassembly reverse -c capture.pcap -o out.frasm # interactive [Y/n] redaction (TTY required)
frameassembly update                               # updates installed binary
frameassembly -h && frameassembly -V               # help / version
```

## Built-In Safety Guards

- **File-only arguments:** Inputs and outputs must be real file paths; `-` is treated as a literal filename rather than `stdin`/`stdout`.
- **Capture-on-root guard:** Passing a `.pcap` or `.pcapng` capture directly to the root command (by extension or file magic) fails with a hint to run `frameassembly reverse <input>` (or `frameassembly show <input>`).
- **Source overwrite protection:** Passing a `.frasm` path as a root compile output, passing a `.pcap`/`.pcapng` path as a `reverse` output, or specifying the same file as both input and output (checked by path and Unix inode) is rejected.
- **Size caps:** Input `.frasm` files are bounded to `64 MiB` (`256 MiB` for capture files in `show` and `reverse`).
- **Non-TTY fail-fast on `-c`:** `reverse -c` / `--confidential` fails immediately before reversing when `stdin` or `stderr` is not an interactive TTY (piping `yes | frameassembly reverse -c` is rejected by design).

## Compilable Smoke Test

Save this minimal file as `smoke.frasm` and test `show`, compile, and `reverse`:

```frameassembly
host client { ip 192.0.2.10 }
host server { ip 198.51.100.20 }

compile {
    client -> server icmp echorequest id 0x100 seq 1 wait 2ms
    client <- server icmp echoreply id 0x100 seq 1
}
```
