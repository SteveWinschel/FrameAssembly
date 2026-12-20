---
title: "CLI Reference"
description: "Complete FrameAssembly v3.7.0 CLI reference: root default compile, 5 subcommands, -o/--output, reverse -c/--confidential, and safety guards."
---

FrameAssembly `v3.7.0` keeps its CLI deliberately lean: compiling `.frasm` code is the default root command, paired with **5 subcommands** (`show`, `reverse`, `update`, `version`, `help`) and visible global `-h` / `--help` and `-V` / `--version` flags.

There are no `compile` or `confidential` subcommands and no `-q`, `--quiet`, `-v`, `--verbose`, `--color`, or `--json` flags.

## Command Summary

| Command | Purpose |
| :--- | :--- |
| `frameassembly <in.frasm\|-> [out.pcap\|out.pcapng\|-]` | Default root compile (`-o`/`--output <FILE>` accepted instead of positional output). Writes `<input_stem>.pcap` by default, or streams `PCAPNG` to `stdout` for `-`. |
| `frameassembly show <in.frasm\|capture.pcap\|capture.pcapng\|->` | Validates `.frasm` code or reads a `.pcap`/`.pcapng` capture and prints a relative-timestamp packet ladder to `stdout` without writing files. |
| `frameassembly reverse [-c\|--confidential] <in.pcap\|-> [out.frasm\|-]` | Decompiles `.pcap`/`.pcapng` back into `.frasm` code (`-o`/`--output <FILE>` accepted instead of positional output). Defaults to `<input_stem>.frasm`, or `stdout` for `-`. |
| `frameassembly update` | Self-updates via Cargo (if installed with Cargo) or SHA-256 verified GitHub Release archive. |
| `frameassembly version` | Prints `frameassembly 3.7.0` (equivalent to `-V` / `--version`). |
| `frameassembly help [subcommand]` | Prints root or subcommand help (equivalent to `-h` / `--help`). |

## Global & Command Flags

- `-h`, `--help` — Visible on the root command and on every subcommand (`frameassembly show -h`, `frameassembly reverse --help`).
- `-V`, `--version` — Visible on the root command and propagated to subcommands (`frameassembly -V`, `frameassembly reverse -V`).
- `-o <FILE>`, `--output <FILE>` — Supported on root compile and `reverse` only. Mutually exclusive with the positional `[OUTPUT]` argument (combining both exits with code `2`). Accepts `--output=<FILE>` and `-o<FILE>` as well.
- `-c`, `--confidential` — Supported on `reverse` only. Requires an interactive terminal (TTY) on `stderr` and `stdin` (or controlling terminal `/dev/tty` on Unix / `CONIN$` on Windows when reading input from `-`), scans 5 confidential categories, prompts `[Y/n]` per non-zero category, and writes auditable `.frasm`.

## Common Invocations

```bash
frameassembly demo.frasm                        # writes classic libpcap demo.pcap
frameassembly demo.frasm -o custom.pcapng       # writes nanosecond PCAPNG
frameassembly demo.frasm custom.pcapng          # equivalent positional output
frameassembly - < demo.frasm | tshark -r -      # streams stdin -> stdout PCAPNG
frameassembly show demo.frasm                   # prints packet ladder (no disk write)
frameassembly show capture.pcapng               # inspects existing capture ladder
frameassembly reverse capture.pcap              # writes capture.frasm
frameassembly reverse capture.pcap -o out.frasm # explicit output via -o
frameassembly reverse -c capture.pcap -o out.frasm
frameassembly reverse - < capture.pcapng > out.frasm
frameassembly update                            # updates installed binary
frameassembly -h && frameassembly -V            # help / version
```

## Streaming With `-`

- **Root compile:** Passing `-` as input reads up to `64 MiB` of `.frasm` code from `stdin`. When output is `-` (or omitted with `stdin` input), FrameAssembly writes nanosecond `PCAPNG` bytes to `stdout`.
- **`show`:** Passing `-` reads up to `256 MiB` from `stdin` (and rejects `.frasm` streams over `64 MiB`). Capture format is auto-detected from libpcap/PCAPNG file magic, so piping `frameassembly - < demo.frasm | frameassembly show -` works cleanly. `BrokenPipe` exits `0` so piping to `head` never produces noise.
- **`reverse`:** Passing `-` reads a capture stream from `stdin` and writes `.frasm` code to `stdout` (unless `-o` / positional output selects a file). Non-fatal warnings, confidential `[Y/n]` prompts, and `hexpayload` notes go to `stderr` so `stdout` remains clean `.frasm`.

## Built-In Safety Guards

- Passing a `.pcap` or `.pcapng` capture directly to the root command fails with a hint to run `frameassembly reverse <input>`.
- Passing a `.frasm` path as a root compile output (positional or `-o`/`--output`) is rejected so source files are never overwritten with binary PCAP bytes.
- Passing a `.pcap` or `.pcapng` path as a `reverse` output (positional or `-o`/`--output`), or specifying the same file as both input and output, is rejected.
- `reverse -c` / `--confidential` fails fast before reversing when no interactive TTY is attached.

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
