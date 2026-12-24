#!/usr/bin/env python3
"""Plug-and-play Hugging Face TRL GRPOTrainer RLVR reward functions for FrameAssembly (.frasm).

Provides deterministic, rootless compiler-in-the-loop reward functions aligned with the
`rlvr_verifiable_tasks` configuration (`5,000` train / `2,000` test rows) of the FrameAssembly AI
Dataset (`v3.8.0`):

- `format_reward_func`: Rewards completions containing a single well-formed fenced
  ```` ```frameassembly ... ``` ```` (or ```` ```frasm ... ``` ````) code block (`1.0` vs `0.0`).
- `frasm_compiler_reward_func`: Invokes the `frameassembly` CLI safely over `stdin`/`stdout`
  (`frameassembly - -`, with temporary-directory fallback), parses the emitted multi-IDB PCAPNG
  stream in pure Python stdlib, and verifies `expected_protocols`, `required_modifiers`,
  `expected_linktypes`, `exact_packet_count`, and `min_wire_bytes` (`1.0` vs `0.0`).

Run `python3 contrib/datasets/rlvr_reward.py --self-test` to validate positive and corrupted
completions sampled from `datasets/data/rlvr_verifiable_tasks/{train,test}.jsonl`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RLVR_DIR = REPO_ROOT / "datasets" / "data" / "rlvr_verifiable_tasks"

MAX_FRASM_CANDIDATE_BYTES = 256 * 1024
DEFAULT_CLI_TIMEOUT_SECONDS = 5.0

FENCED_BLOCK_PATTERN = re.compile(
    r"```(?:frameassembly|frasm)[ \t]*\r?\n(.*?)```",
    flags=re.DOTALL,
)
ANY_FENCE_OPEN_PATTERN = re.compile(r"```(?:frameassembly|frasm)\b")
TOKEN_WORD_PATTERN = re.compile(r"\b[a-z][a-z0-9]*\b")

PCAPNG_SHB_TYPE = 0x0A0D0D0A
PCAPNG_IDB_TYPE = 0x00000001
PCAPNG_EPB_TYPE = 0x00000006
PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D


def completion_to_text(completion: Any) -> str:
    """Extracts the assistant text string from a TRL conversational or plain-text completion."""
    if isinstance(completion, str):
        return completion
    if isinstance(completion, dict):
        content = completion.get("content", "")
        return content if isinstance(content, str) else ""
    if isinstance(completion, Sequence):
        parts: list[str] = []
        for item in completion:
            if isinstance(item, dict) and isinstance(item.get("content"), str):
                parts.append(item["content"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def extract_frasm_block(text: str) -> str | None:
    """Extracts the sole fenced ````frameassembly` or ````frasm` code block, or returns `None`."""
    if not text or "\x00" in text:
        return None
    fence_opens = ANY_FENCE_OPEN_PATTERN.findall(text)
    matches = FENCED_BLOCK_PATTERN.findall(text)
    if len(fence_opens) != 1 or len(matches) != 1:
        return None
    snippet = matches[0].strip()
    if not snippet or len(snippet.encode("utf-8", errors="replace")) > MAX_FRASM_CANDIDATE_BYTES:
        return None
    return snippet


def strip_comments_and_strings(frasm_code: str) -> str:
    """Strips `//` line comments and double-quoted literals so only `.frasm` code tokens remain."""
    out: list[str] = []
    idx = 0
    length = len(frasm_code)
    while idx < length:
        ch = frasm_code[idx]
        if ch == "/" and idx + 1 < length and frasm_code[idx + 1] == "/":
            nl = frasm_code.find("\n", idx + 2)
            if nl == -1:
                break
            out.append("\n")
            idx = nl + 1
        elif ch == '"':
            out.append(" ")
            idx += 1
            while idx < length:
                c2 = frasm_code[idx]
                if c2 == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if c2 == '"':
                    idx += 1
                    break
                idx += 1
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def extract_code_tokens(frasm_code: str) -> set[str]:
    """Returns all lowercase `[a-z][a-z0-9]*` lexical words outside comments and string literals."""
    stripped = strip_comments_and_strings(frasm_code)
    return set(TOKEN_WORD_PATTERN.findall(stripped))


def resolve_frameassembly_binary(auto_build: bool = False) -> str:
    """Locates the `frameassembly` compiler CLI binary via env, local build targets, or `PATH`."""
    env_bin = os.environ.get("FRAMEASSEMBLY_BIN")
    if env_bin:
        env_path = Path(env_bin)
        if env_path.is_file():
            return str(env_path)

    exe_name = "frameassembly.exe" if os.name == "nt" else "frameassembly"
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / exe_name
        if candidate.is_file():
            return str(candidate)

    which_bin = shutil.which("frameassembly")
    if which_bin:
        return which_bin

    if auto_build and (REPO_ROOT / "Cargo.toml").is_file():
        build = subprocess.run(
            ["cargo", "build", "--locked", "--bin", "frameassembly"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        candidate = REPO_ROOT / "target" / "debug" / exe_name
        if build.returncode == 0 and candidate.is_file():
            return str(candidate)

    raise FileNotFoundError(
        "Could not locate `frameassembly` binary. Set FRAMEASSEMBLY_BIN, install `frameassembly` "
        "on PATH, or run `cargo build --locked --bin frameassembly`."
    )


def parse_pcapng_metrics(pcapng_bytes: bytes) -> tuple[int, int, list[int]] | None:
    """Parses `(packet_count, total_wire_bytes, sorted_unique_linktypes)` from PCAPNG bytes."""
    if len(pcapng_bytes) < 28:
        return None

    endian = "<"
    offset = 0
    total_len = len(pcapng_bytes)
    idb_linktypes: list[int] = []
    emitted_linktypes: set[int] = set()
    packet_count = 0
    total_wire_bytes = 0

    while offset + 12 <= total_len:
        block_type = struct.unpack_from(f"{endian}I", pcapng_bytes, offset)[0]
        if block_type == PCAPNG_SHB_TYPE:
            if offset + 12 > total_len:
                return None
            bom_le = struct.unpack_from("<I", pcapng_bytes, offset + 8)[0]
            bom_be = struct.unpack_from(">I", pcapng_bytes, offset + 8)[0]
            if bom_le == PCAPNG_BYTE_ORDER_MAGIC:
                endian = "<"
            elif bom_be == PCAPNG_BYTE_ORDER_MAGIC:
                endian = ">"
            else:
                return None
            idb_linktypes.clear()

        block_len = struct.unpack_from(f"{endian}I", pcapng_bytes, offset + 4)[0]
        if block_len < 12 or block_len % 4 != 0 or offset + block_len > total_len:
            return None
        trailing_len = struct.unpack_from(f"{endian}I", pcapng_bytes, offset + block_len - 4)[0]
        if trailing_len != block_len:
            return None

        if block_type == PCAPNG_IDB_TYPE:
            if block_len < 20:
                return None
            linktype = struct.unpack_from(f"{endian}H", pcapng_bytes, offset + 8)[0]
            idb_linktypes.append(int(linktype))
        elif block_type == PCAPNG_EPB_TYPE:
            if block_len < 32:
                return None
            interface_id, _ts_hi, _ts_lo, _cap_len, orig_len = struct.unpack_from(
                f"{endian}IIIII", pcapng_bytes, offset + 8
            )
            if interface_id >= len(idb_linktypes):
                return None
            emitted_linktypes.add(idb_linktypes[interface_id])
            packet_count += 1
            total_wire_bytes += int(orig_len)

        offset += block_len

    if offset != total_len or packet_count == 0:
        return None
    return packet_count, total_wire_bytes, sorted(emitted_linktypes)


def compile_frasm_via_cli(
    frasm_code: str,
    binary_path: str,
    timeout_seconds: float = DEFAULT_CLI_TIMEOUT_SECONDS,
    use_tempfile: bool = False,
) -> bytes | None:
    """Compiles `.frasm` code using `frameassembly` via stdin/stdout or an isolated temp directory."""
    encoded = frasm_code.encode("utf-8", errors="strict")
    if len(encoded) > MAX_FRASM_CANDIDATE_BYTES or b"\x00" in encoded:
        return None

    try:
        if not use_tempfile:
            proc = subprocess.run(
                [binary_path, "-", "-"],
                input=encoded,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout:
                return None
            return proc.stdout

        with tempfile.TemporaryDirectory(prefix="fa_rlvr_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            in_path = tmp_root / "candidate.frasm"
            out_path = tmp_root / "candidate.pcapng"
            in_path.write_bytes(encoded)
            proc = subprocess.run(
                [binary_path, str(in_path), str(out_path)],
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode != 0 or not out_path.is_file():
                return None
            return out_path.read_bytes()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


def format_reward_func(completions: Sequence[Any], **kwargs: Any) -> list[float]:
    """TRL `GRPOTrainer` format reward (`1.0` iff completion wraps non-empty `.frasm` in one fence)."""
    _ = kwargs
    rewards: list[float] = []
    for completion in completions:
        text = completion_to_text(completion)
        rewards.append(1.0 if extract_frasm_block(text) is not None else 0.0)
    return rewards


def frasm_compiler_reward_func(
    completions: Sequence[Any],
    expected_protocols: Sequence[Sequence[str]] | None = None,
    required_modifiers: Sequence[Sequence[str]] | None = None,
    expected_linktypes: Sequence[Sequence[int]] | None = None,
    exact_packet_count: Sequence[int] | None = None,
    min_wire_bytes: Sequence[int] | None = None,
    **kwargs: Any,
) -> list[float]:
    """TRL `GRPOTrainer` verifiable compiler reward (`1.0` iff compile + all RLVR checks pass)."""
    binary_path = str(kwargs.get("binary_path") or resolve_frameassembly_binary(auto_build=False))
    timeout_seconds = float(kwargs.get("timeout_seconds", DEFAULT_CLI_TIMEOUT_SECONDS))
    use_tempfile = bool(kwargs.get("use_tempfile", False))

    batch_size = len(completions)
    rewards: list[float] = []

    for idx in range(batch_size):
        text = completion_to_text(completions[idx])
        frasm_code = extract_frasm_block(text)
        if frasm_code is None:
            rewards.append(0.0)
            continue

        code_tokens = extract_code_tokens(frasm_code)
        if expected_protocols is not None:
            if any(proto not in code_tokens for proto in expected_protocols[idx]):
                rewards.append(0.0)
                continue
        if required_modifiers is not None:
            if any(mod not in code_tokens for mod in required_modifiers[idx]):
                rewards.append(0.0)
                continue

        pcapng_bytes = compile_frasm_via_cli(
            frasm_code,
            binary_path=binary_path,
            timeout_seconds=timeout_seconds,
            use_tempfile=use_tempfile,
        )
        if pcapng_bytes is None:
            rewards.append(0.0)
            continue

        parsed = parse_pcapng_metrics(pcapng_bytes)
        if parsed is None:
            rewards.append(0.0)
            continue
        packet_count, wire_bytes, linktypes = parsed

        if expected_linktypes is not None:
            target_lts = sorted(int(lt) for lt in set(expected_linktypes[idx]))
            if linktypes != target_lts:
                rewards.append(0.0)
                continue
        if exact_packet_count is not None and packet_count != int(exact_packet_count[idx]):
            rewards.append(0.0)
            continue
        if min_wire_bytes is not None and wire_bytes < int(min_wire_bytes[idx]):
            rewards.append(0.0)
            continue

        rewards.append(1.0)

    return rewards


def build_corrupted_completion(record: dict[str, Any], variant: int) -> list[dict[str, str]]:
    """Constructs a deterministic negative completion testing format, syntax, and constraint gates."""
    ref_frasm: str = record["reference_frasm"]
    mode = variant % 5
    if mode == 0:
        # Missing fenced block
        return [{"role": "assistant", "content": ref_frasm}]
    if mode == 1:
        # Strict-lowercase syntax violation (uppercase keyword)
        bad = ref_frasm.replace("compile", "COMPILE", 1)
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    if mode == 2:
        # Drop required modifier keyword from the program
        target_mod = record["required_modifiers"][0]
        bad = re.sub(rf"\b{re.escape(target_mod)}\b", "INVALIDMOD", ref_frasm, count=1)
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    if mode == 3:
        # Wrong packet count (wrap compile body in extra repeat 3 { ... } so frame count triples)
        bad = ref_frasm.replace("compile {\n", "compile {\n    repeat 3 {\n", 1)
        if bad.endswith("}"):
            bad = bad[:-1] + "    }\n}"
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    # Wrong protocol substitution (swap expected protocol with an unrelated valid protocol)
    first_proto = record["expected_protocols"][0]
    replacement = "whois" if first_proto != "whois" else "finger"
    bad = re.sub(rf"\b{re.escape(first_proto)}\b", replacement, ref_frasm, count=1)
    return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]


def run_self_test(data_dir: Path, samples_per_split: int) -> int:
    """Samples RLVR train/test rows and asserts positive=1.0 and corrupted=0.0 rewards."""
    binary_path = resolve_frameassembly_binary(auto_build=True)
    total_checked = 0

    for split_name in ("train", "test"):
        split_path = data_dir / f"{split_name}.jsonl"
        if not split_path.is_file():
            print(f"Missing RLVR split: {split_path}", file=sys.stderr)
            return 1

        rows: list[dict[str, Any]] = []
        with split_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    rows.append(json.loads(line))
        if not rows:
            print(f"Empty RLVR split: {split_path}", file=sys.stderr)
            return 1

        step = max(1, len(rows) // max(1, samples_per_split))
        sampled = rows[::step][:samples_per_split]

        pos_completions = [row["completion"] for row in sampled]
        exp_protos = [row["expected_protocols"] for row in sampled]
        req_mods = [row["required_modifiers"] for row in sampled]
        exp_lts = [row["expected_linktypes"] for row in sampled]
        pkt_counts = [row["exact_packet_count"] for row in sampled]
        min_bytes = [row["min_wire_bytes"] for row in sampled]

        pos_fmt = format_reward_func(completions=pos_completions)
        pos_cmp = frasm_compiler_reward_func(
            completions=pos_completions,
            expected_protocols=exp_protos,
            required_modifiers=req_mods,
            expected_linktypes=exp_lts,
            exact_packet_count=pkt_counts,
            min_wire_bytes=min_bytes,
            binary_path=binary_path,
        )
        # Also verify temp-file execution mode on the first sample of each split
        tmp_cmp = frasm_compiler_reward_func(
            completions=pos_completions[:1],
            expected_protocols=exp_protos[:1],
            required_modifiers=req_mods[:1],
            expected_linktypes=exp_lts[:1],
            exact_packet_count=pkt_counts[:1],
            min_wire_bytes=min_bytes[:1],
            binary_path=binary_path,
            use_tempfile=True,
        )
        if tmp_cmp != [1.0]:
            raise AssertionError(f"Tempfile compile check failed on {sampled[0]['id']}: {tmp_cmp}")

        for row, fmt_score, cmp_score in zip(sampled, pos_fmt, pos_cmp):
            if fmt_score != 1.0 or cmp_score != 1.0:
                raise AssertionError(
                    f"Positive RLVR completion failed on {row['id']}: "
                    f"format={fmt_score}, compiler={cmp_score}"
                )

        neg_completions = [
            build_corrupted_completion(row, idx) for idx, row in enumerate(sampled)
        ]
        neg_fmt = format_reward_func(completions=neg_completions)
        neg_cmp = frasm_compiler_reward_func(
            completions=neg_completions,
            expected_protocols=exp_protos,
            required_modifiers=req_mods,
            expected_linktypes=exp_lts,
            exact_packet_count=pkt_counts,
            min_wire_bytes=min_bytes,
            binary_path=binary_path,
        )
        for idx, (row, fmt_score, cmp_score) in enumerate(zip(sampled, neg_fmt, neg_cmp)):
            if idx % 5 == 0 and fmt_score != 0.0:
                raise AssertionError(
                    f"Unfenced corrupted completion scored non-zero format reward on {row['id']}"
                )
            if cmp_score != 0.0:
                raise AssertionError(
                    f"Corrupted RLVR completion (mode={idx % 5}) scored {cmp_score} on {row['id']}"
                )

        total_checked += len(sampled)

    print(
        f"OK: rlvr_reward.py self-test verified {total_checked} positive completions (1.0/1.0) "
        f"and {total_checked} corrupted completions (0.0) using {binary_path}"
    )
    return 0


def main() -> int:
    """CLI entry point supporting `--self-test` against `rlvr_verifiable_tasks` JSONL splits."""
    parser = argparse.ArgumentParser(
        description="FrameAssembly RLVR reward functions for Hugging Face TRL GRPOTrainer."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Sample records from rlvr_verifiable_tasks/{train,test}.jsonl and verify rewards.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_RLVR_DIR,
        help="Path to datasets/data/rlvr_verifiable_tasks (default: repo datasets/data/rlvr_verifiable_tasks).",
    )
    parser.add_argument(
        "--samples-per-split",
        type=int,
        default=30,
        help="Number of stratified samples per split during --self-test (default: 30).",
    )
    args = parser.parse_args()

    if not args.self_test:
        parser.print_help()
        return 0
    return run_self_test(args.data_dir, args.samples_per_split)


if __name__ == "__main__":
    sys.exit(main())
