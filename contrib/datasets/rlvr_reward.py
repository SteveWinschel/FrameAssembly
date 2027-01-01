#!/usr/bin/env python3
"""Plug-and-play Hugging Face TRL GRPOTrainer RLVR reward functions for FrameAssembly (.frasm).

Provides deterministic, rootless compiler-in-the-loop reward functions aligned with the
`rlvr_verifiable_tasks` configuration (`5,500` train / `2,500` test rows) of the FrameAssembly AI
Dataset (`v4.0.0`):

- `format_reward_func`: Rewards completions containing a single well-formed fenced
  ```` ```frameassembly ... ``` ```` (or ```` ```frasm ... ``` ````) code block (`1.0` vs `0.0`).
- `frasm_compiler_reward_func`: Invokes the file-based `frameassembly` CLI using an isolated
  temporary directory (`frameassembly <in.frasm> -o <out.pcapng>` plus
  `frameassembly reverse <out.pcapng> -o <rev.frasm>`), parses the emitted multi-IDB PCAPNG file
  in pure Python stdlib, and returns dense graded partial credit in `[0.0, 1.0]` (`1.0` iff all
  compile, `expected_protocols`, `required_modifiers`, `expected_linktypes`,
  `exact_packet_count`, `min_wire_bytes`, and `reverse` roundtrip checks pass; optional
  `strict_binary=True` collapses partial credit `< 1.0` to `0.0` for strict `pass@1` evaluation).

Run `python3 contrib/datasets/rlvr_reward.py --self-test` to validate positive and corrupted
completions (including partial-credit wrong-count and wrong-protocol modes) sampled from
`datasets/data/rlvr_verifiable_tasks/{train,test}.jsonl`.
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

STRUCTURAL_SKIP_TOKENS = frozenset(
    {
        "host",
        "ip",
        "ipv4",
        "ipv6",
        "mac",
        "config",
        "flow",
        "capture",
        "copies",
        "iterations",
        "ns",
        "us",
        "ms",
        "s",
        "m",
        "h",
        "d",
    }
)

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
) -> bytes | None:
    """Compiles `.frasm` code using the file-based `frameassembly` CLI inside a temporary directory."""
    encoded = frasm_code.encode("utf-8", errors="strict")
    if len(encoded) > MAX_FRASM_CANDIDATE_BYTES or b"\x00" in encoded:
        return None

    try:
        with tempfile.TemporaryDirectory(prefix="fa_rlvr_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            in_path = tmp_root / "candidate.frasm"
            out_path = tmp_root / "candidate.pcapng"
            in_path.write_bytes(encoded)
            proc = subprocess.run(
                [binary_path, str(in_path), "-o", str(out_path)],
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode != 0 or not out_path.is_file():
                return None
            return out_path.read_bytes()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


def compile_and_reverse_frasm_via_cli(
    frasm_code: str,
    binary_path: str,
    timeout_seconds: float = DEFAULT_CLI_TIMEOUT_SECONDS,
) -> tuple[int, int, list[int], bool] | None:
    """Compiles `.frasm`, parses PCAPNG metrics, and checks `reverse` inside one temp directory."""
    encoded = frasm_code.encode("utf-8", errors="strict")
    if len(encoded) > MAX_FRASM_CANDIDATE_BYTES or b"\x00" in encoded:
        return None

    try:
        with tempfile.TemporaryDirectory(prefix="fa_rlvr_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            in_path = tmp_root / "candidate.frasm"
            out_path = tmp_root / "candidate.pcapng"
            rev_path = tmp_root / "reversed.frasm"
            in_path.write_bytes(encoded)
            proc = subprocess.run(
                [binary_path, str(in_path), "-o", str(out_path)],
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode != 0 or not out_path.is_file():
                return None
            parsed = parse_pcapng_metrics(out_path.read_bytes())
            if parsed is None:
                return None
            packet_count, wire_bytes, linktypes = parsed

            rev_proc = subprocess.run(
                [binary_path, "reverse", str(out_path), "-o", str(rev_path)],
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            reverse_ok = (
                rev_proc.returncode == 0
                and rev_path.is_file()
                and len(rev_path.read_bytes().strip()) > 0
            )
            return packet_count, wire_bytes, linktypes, reverse_ok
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
    strict_binary: bool = False,
    **kwargs: Any,
) -> list[float]:
    """TRL `GRPOTrainer` dense graded compiler reward in `[0.0, 1.0]` (`1.0` iff all checks pass)."""
    binary_path = str(kwargs.get("binary_path") or resolve_frameassembly_binary(auto_build=False))
    timeout_seconds = float(kwargs.get("timeout_seconds", DEFAULT_CLI_TIMEOUT_SECONDS))

    batch_size = len(completions)
    rewards: list[float] = []

    for idx in range(batch_size):
        text = completion_to_text(completions[idx])
        frasm_code = extract_frasm_block(text)
        if frasm_code is None:
            rewards.append(0.0)
            continue

        code_tokens = extract_code_tokens(frasm_code)
        if expected_protocols is None or len(expected_protocols[idx]) == 0:
            proto_passed = True
            proto_credit = 0.25
        else:
            exp_protos_row = expected_protocols[idx]
            matched_protos = sum(1 for proto in exp_protos_row if proto in code_tokens)
            proto_passed = matched_protos == len(exp_protos_row)
            proto_credit = 0.25 * (matched_protos / len(exp_protos_row))

        if required_modifiers is None or len(required_modifiers[idx]) == 0:
            mod_passed = True
            mod_credit = 0.20
        else:
            req_mods_row = required_modifiers[idx]
            matched_mods = sum(1 for mod in req_mods_row if mod in code_tokens)
            mod_passed = matched_mods == len(req_mods_row)
            mod_credit = 0.20 * (matched_mods / len(req_mods_row))

        if strict_binary and not (proto_passed and mod_passed):
            rewards.append(0.0)
            continue

        compiled = compile_and_reverse_frasm_via_cli(
            frasm_code,
            binary_path=binary_path,
            timeout_seconds=timeout_seconds,
        )
        if compiled is None:
            rewards.append(0.0)
            continue
        packet_count, wire_bytes, linktypes, rev_passed = compiled

        lt_passed = (
            True
            if expected_linktypes is None
            else linktypes == sorted(int(lt) for lt in set(expected_linktypes[idx]))
        )
        pkt_passed = (
            True
            if exact_packet_count is None
            else packet_count == int(exact_packet_count[idx])
        )
        bytes_passed = (
            True
            if min_wire_bytes is None
            else wire_bytes >= int(min_wire_bytes[idx])
        )

        all_passed = (
            proto_passed
            and mod_passed
            and lt_passed
            and pkt_passed
            and bytes_passed
            and rev_passed
        )
        if all_passed:
            rewards.append(1.0)
        elif strict_binary:
            rewards.append(0.0)
        else:
            score = (
                0.25
                + proto_credit
                + mod_credit
                + (0.075 if lt_passed else 0.0)
                + (0.075 if pkt_passed else 0.0)
                + (0.075 if bytes_passed else 0.0)
                + (0.075 if rev_passed else 0.0)
            )
            rewards.append(round(score, 6))

    return rewards


def build_corrupted_completion(record: dict[str, Any], variant: int) -> list[dict[str, str]]:
    """Constructs deterministic negative completions testing format, syntax, and partial-credit gates."""
    ref_frasm: str = record["reference_frasm"]
    mode = variant % 5
    if mode == 0:
        # Missing fenced block
        return [{"role": "assistant", "content": ref_frasm}]
    if mode == 1:
        # Strict-lowercase syntax violation (uppercase keyword)
        bad = re.sub(r"\bcapture\b", "CAPTURE", ref_frasm, count=1)
        if bad == ref_frasm:
            bad = ref_frasm.replace("host ", "HOST ", 1)
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    if mode == 2:
        # Invalid modifier syntax violation
        req_mods = [
            mod
            for mod in (record.get("required_modifiers") or [])
            if mod not in STRUCTURAL_SKIP_TOKENS
        ] or record["expected_protocols"]
        target_mod = req_mods[0]
        bad = re.sub(rf"\b{re.escape(target_mod)}\b", "INVALIDMOD", ref_frasm, count=1)
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    if mode == 3:
        # Compilable wrong packet count (wrap capture body in extra copies 3 { ... } so count triples)
        stripped_ref = ref_frasm.rstrip()
        bad = stripped_ref.replace("capture {\n", "capture {\n    copies 3 {\n", 1)
        if bad.endswith("}"):
            bad = bad[:-1] + "    }\n}"
        return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]
    # Mode 4: Guaranteed-compilable wrong-protocol substitution preserving declared hosts
    host_matches = re.findall(r"(host\s+([A-Za-z0-9_-]+)\s*\{[^}]*\})", ref_frasm)
    host_blocks = "\n".join(match[0] for match in host_matches)
    h1, h2 = host_matches[0][1], host_matches[1][1]
    exp_set = set(record.get("expected_protocols", ()))
    both_have_ip = all(
        re.search(r"\b(?:ip|ipv4|ipv6)\s+", match[0]) is not None for match in host_matches[:2]
    )
    if not both_have_ip:
        wrong_proto = "lldp" if "arp" in exp_set else "arp"
    else:
        wrong_proto = "finger" if "whois" in exp_set else "whois"
    bad = f"{host_blocks}\ncapture {{\n    {h1} -> {h2} {wrong_proto}\n}}"
    return [{"role": "assistant", "content": f"```frameassembly\n{bad}\n```"}]


def run_self_test(data_dir: Path, samples_per_split: int) -> int:
    """Samples RLVR train/test rows and asserts positive=1.0, hard-fail=0.0, and partial-credit scores."""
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
        pos_cmp_strict = frasm_compiler_reward_func(
            completions=pos_completions,
            expected_protocols=exp_protos,
            required_modifiers=req_mods,
            expected_linktypes=exp_lts,
            exact_packet_count=pkt_counts,
            min_wire_bytes=min_bytes,
            strict_binary=True,
            binary_path=binary_path,
        )

        for row, fmt_score, cmp_score, strict_score in zip(
            sampled, pos_fmt, pos_cmp, pos_cmp_strict
        ):
            if fmt_score != 1.0 or cmp_score != 1.0 or strict_score != 1.0:
                raise AssertionError(
                    f"Positive RLVR completion failed on {row['id']}: "
                    f"format={fmt_score}, compiler={cmp_score}, strict={strict_score}"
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
        neg_cmp_strict = frasm_compiler_reward_func(
            completions=neg_completions,
            expected_protocols=exp_protos,
            required_modifiers=req_mods,
            expected_linktypes=exp_lts,
            exact_packet_count=pkt_counts,
            min_wire_bytes=min_bytes,
            strict_binary=True,
            binary_path=binary_path,
        )
        for idx, (row, fmt_score, cmp_score, strict_score) in enumerate(
            zip(sampled, neg_fmt, neg_cmp, neg_cmp_strict)
        ):
            mode = idx % 5
            if mode == 0:
                if fmt_score != 0.0 or cmp_score != 0.0 or strict_score != 0.0:
                    raise AssertionError(
                        f"Mode 0 (unfenced) unexpected score on {row['id']}: "
                        f"format={fmt_score}, compiler={cmp_score}, strict={strict_score}"
                    )
            elif mode in (1, 2):
                if fmt_score != 1.0 or cmp_score != 0.0 or strict_score != 0.0:
                    raise AssertionError(
                        f"Mode {mode} (compile error) unexpected score on {row['id']}: "
                        f"format={fmt_score}, compiler={cmp_score}, strict={strict_score}"
                    )
            else:
                if fmt_score != 1.0 or not (0.25 <= cmp_score < 1.0) or strict_score != 0.0:
                    raise AssertionError(
                        f"Mode {mode} (partial credit) unexpected score on {row['id']}: "
                        f"format={fmt_score}, compiler={cmp_score}, strict={strict_score}"
                    )

        total_checked += len(sampled)

    print(
        f"OK: rlvr_reward.py self-test verified {total_checked} positive completions (1.0/1.0) "
        f"and {total_checked} corrupted completions (0.0 hard-fail & 0.25..<1.0 graded partial credit) "
        f"using {binary_path}"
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
