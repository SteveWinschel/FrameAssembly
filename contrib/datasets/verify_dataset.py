#!/usr/bin/env python3
"""Stdlib-only validator for the 60,000-row FrameAssembly AI Dataset (7 configs / 13 splits)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ALLOWED_IPV4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)

ALLOWED_IPV6_NETS = (
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("ff00::/8"),
)

IPV4_CONTEXT_PATTERN = re.compile(
    r'\b(?:ip|ipv4|rdata|prefix|nexthop|nlri|withdraw|nasip|framedip|routerid|areaid|bgpid|vip|'
    r'agentip|ciaddr|yiaddr|siaddr|router|dnsserver|gateway|group|spa|senderip|tpa|targetip|'
    r'clientip|serverip|addr|rasaddr)\s+(?:random\s+)?'
    r'"?(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?"?\b'
)

IPV6_CONTEXT_PATTERN = re.compile(
    r'\b(?:ip|ipv6|rdata|prefix|nexthop|nlri|withdraw|target|multicastaddr|addr|rasaddr|gateway)\s+'
    r'(?:random\s+)?"?([0-9a-fA-F:]*:[0-9a-fA-F:]+)(?:/\d{1,3})?"?'
)

FENCED_FRASM_PATTERN = re.compile(
    r"```(?:frameassembly|frasm)[ \t]*\n(.*?)\n```",
    flags=re.DOTALL,
)

REQUIRED_CONFIDENTIAL_SUBFIELDS = {
    "ip_count",
    "mac_and_l2_count",
    "names_and_ids_count",
    "credentials_count",
    "payloads_and_bodies_count",
}

REQUIRED_FRAME_SUMMARY_SUBFIELDS = {
    "endpoints",
    "protocol",
    "summary",
}

REQUIRED_CHATML_SUBFIELDS = {
    "role",
    "content",
}

REQUIRED_NEW_DPO_CATEGORIES = {
    "bare_flag_unexpected_arg",
    "underscore_modifier",
    "multi_arg_modifier_arity",
    "out_of_range_numeric_or_enum",
    "invalid_transport_override",
    "wave3_semantic_bounds",
    "v4_structural_migration",
}

EXPECTED_PRELUDE_FLOW_COUNT = 16
EXPECTED_DATATYPE_COUNT = 15
EXPECTED_PROTOCOLS_SCHEMA_VERSION = "1.1"
REQUIRED_PRELUDE_FLOW_KEYS = {
    "name",
    "module",
    "signature",
    "params",
    "emitted_packets",
    "summary",
}
REQUIRED_DATATYPE_KEYS = {
    "name",
    "allows_random",
    "allows_range",
    "summary",
}

SFT_3TURN_ROLES = ("system", "user", "assistant")
SFT_5TURN_ROLES = ("system", "user", "assistant", "user", "assistant")

EXPECTED_RLVR_FAMILIES = {
    "single_protocol_constraints",
    "multi_layer_wrapper_flow",
    "stateful_transport_override",
    "security_and_ot_scenario",
    "mctp_multi_linktype",
}

EXPECTED_RELEASE_DATE = "2027-01-01"
EXPECTED_PROTOCOL_COUNT = 1175
EXPECTED_CONFIG_COUNT = 7
EXPECTED_SPLIT_COUNT = 13
EXPECTED_FILESET_COUNT = 6
EXPECTED_TOTAL_RECORDS = 60_000
MAX_JSONL_BYTES = 35 * 1024 * 1024

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASETS_ROOT = REPO_ROOT / "datasets"
REGISTRY_DIR = REPO_ROOT / "src" / "ast" / "registry"

SPLIT_SPECS: dict[str, dict[str, Any]] = {
    "data/text_to_frasm/train.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "frasm",
            "osi_layer",
            "protocols",
            "packet_count",
            "wire_bytes",
            "packet_ladder",
            "first_frame_hex",
            "messages",
        ],
        "config": "text_to_frasm",
        "split": "train",
        "expected_count": 14_000,
    },
    "data/text_to_frasm/test.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "frasm",
            "osi_layer",
            "protocols",
            "packet_count",
            "wire_bytes",
            "packet_ladder",
            "first_frame_hex",
            "messages",
        ],
        "config": "text_to_frasm",
        "split": "test",
        "expected_count": 3_000,
    },
    "data/pcap_decompile_and_redact/train.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "first_frame_hex",
            "packet_count",
            "packet_ladder",
            "reversed_frasm",
            "confidential_counts",
            "redacted_frasm",
            "protocols",
            "messages",
        ],
        "config": "pcap_decompile_and_redact",
        "split": "train",
        "expected_count": 6_500,
    },
    "data/pcap_decompile_and_redact/test.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "first_frame_hex",
            "packet_count",
            "packet_ladder",
            "reversed_frasm",
            "confidential_counts",
            "redacted_frasm",
            "protocols",
            "messages",
        ],
        "config": "pcap_decompile_and_redact",
        "split": "test",
        "expected_count": 2_000,
    },
    "data/compiler_dpo_repair/train.jsonl": {
        "required": [
            "id",
            "split",
            "prompt",
            "chosen",
            "rejected",
            "error_category",
            "compiler_error",
            "compiler_help",
            "protocols",
        ],
        "config": "compiler_dpo_repair",
        "split": "train",
        "expected_count": 6_500,
    },
    "data/compiler_dpo_repair/test.jsonl": {
        "required": [
            "id",
            "split",
            "prompt",
            "chosen",
            "rejected",
            "error_category",
            "compiler_error",
            "compiler_help",
            "protocols",
        ],
        "config": "compiler_dpo_repair",
        "split": "test",
        "expected_count": 2_000,
    },
    "data/frasm_edit_and_refactor/train.jsonl": {
        "required": [
            "id",
            "split",
            "edit_type",
            "instruction",
            "baseline_frasm",
            "target_frasm",
            "protocols",
            "baseline_packet_count",
            "target_packet_count",
            "packet_delta",
            "baseline_wire_bytes",
            "target_wire_bytes",
            "wire_byte_delta",
            "messages",
        ],
        "config": "frasm_edit_and_refactor",
        "split": "train",
        "expected_count": 6_500,
    },
    "data/frasm_edit_and_refactor/test.jsonl": {
        "required": [
            "id",
            "split",
            "edit_type",
            "instruction",
            "baseline_frasm",
            "target_frasm",
            "protocols",
            "baseline_packet_count",
            "target_packet_count",
            "packet_delta",
            "baseline_wire_bytes",
            "target_wire_bytes",
            "wire_byte_delta",
            "messages",
        ],
        "config": "frasm_edit_and_refactor",
        "split": "test",
        "expected_count": 2_500,
    },
    "data/wire_hex_to_frasm_and_summary/train.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "linktype",
            "wire_bytes",
            "frame_hex_truncated",
            "frame_hex",
            "decompiled_frasm",
            "frame_summary",
            "protocols",
            "messages",
        ],
        "config": "wire_hex_to_frasm_and_summary",
        "split": "train",
        "expected_count": 5_000,
    },
    "data/wire_hex_to_frasm_and_summary/test.jsonl": {
        "required": [
            "id",
            "split",
            "instruction",
            "linktype",
            "wire_bytes",
            "frame_hex_truncated",
            "frame_hex",
            "decompiled_frasm",
            "frame_summary",
            "protocols",
            "messages",
        ],
        "config": "wire_hex_to_frasm_and_summary",
        "split": "test",
        "expected_count": 2_000,
    },
    "data/rlvr_verifiable_tasks/train.jsonl": {
        "required": [
            "id",
            "split",
            "task_family",
            "difficulty",
            "prompt",
            "completion",
            "expected_protocols",
            "required_modifiers",
            "expected_linktypes",
            "exact_packet_count",
            "min_wire_bytes",
            "reference_frasm",
            "reference_first_frame_hex",
        ],
        "config": "rlvr_verifiable_tasks",
        "split": "train",
        "expected_count": 5_500,
    },
    "data/rlvr_verifiable_tasks/test.jsonl": {
        "required": [
            "id",
            "split",
            "task_family",
            "difficulty",
            "prompt",
            "completion",
            "expected_protocols",
            "required_modifiers",
            "expected_linktypes",
            "exact_packet_count",
            "min_wire_bytes",
            "reference_frasm",
            "reference_first_frame_hex",
        ],
        "config": "rlvr_verifiable_tasks",
        "split": "test",
        "expected_count": 2_500,
    },
    "data/eval_benchmark/test.jsonl": {
        "required": [
            "id",
            "task_family",
            "category",
            "difficulty",
            "prompt",
            "expected_protocols",
            "min_packets",
            "reference_frasm",
            "reference_packet_ladder",
        ],
        "config": "eval_benchmark",
        "split": "test",
        "expected_count": 2_000,
    },
}


def normalized_hash(text: str) -> str:
    """Returns SHA-256 hex digest of whitespace-collapsed lowercase text."""
    normalized = " ".join(text.split()).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def check_no_nul_or_cr(path: Path) -> None:
    """Asserts a file contains zero raw 0x00 NUL or 0x0D CR bytes."""
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise AssertionError(f"Raw NUL byte (0x00) found in {path}")
    if b"\x0d" in raw:
        raise AssertionError(f"Raw CR byte (0x0D) found in {path}")


def validate_frasm_ips(frasm_text: str, context: str) -> None:
    """Asserts every IP literal in frasm_text belongs to approved private/documentation ranges."""
    for match in IPV4_CONTEXT_PATTERN.finditer(frasm_text):
        address = ipaddress.IPv4Address(match.group(1))
        if not any(address in network for network in ALLOWED_IPV4_NETS):
            raise AssertionError(f"Non-documentation/non-RFC1918 IPv4 {address} in {context}")
    for match in IPV6_CONTEXT_PATTERN.finditer(frasm_text):
        candidate = match.group(1)
        try:
            address = ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        if not any(address in network for network in ALLOWED_IPV6_NETS):
            raise AssertionError(f"Non-documentation/non-ULA IPv6 {address} in {context}")


def validate_chatml_list(
    messages: Any,
    expected_roles: tuple[str, ...],
    context: str,
) -> list[str]:
    """Validates a ChatML message list against expected role sequence and returns contents."""
    if not isinstance(messages, list) or len(messages) != len(expected_roles):
        raise AssertionError(
            f"Expected {len(expected_roles)} ChatML messages in {context}, got {type(messages)}"
        )
    contents: list[str] = []
    for idx, (msg, exp_role) in enumerate(zip(messages, expected_roles)):
        if not isinstance(msg, dict) or set(msg.keys()) != REQUIRED_CHATML_SUBFIELDS:
            raise AssertionError(f"Invalid ChatML dict keys at index {idx} in {context}")
        if msg.get("role") != exp_role:
            raise AssertionError(
                f"Expected ChatML role {exp_role!r} at index {idx} in {context}, got {msg.get('role')!r}"
            )
        content = msg.get("content")
        if not isinstance(content, str) or not content.strip():
            raise AssertionError(f"Empty ChatML content at index {idx} in {context}")
        contents.append(content)
    return contents


def extract_any_assistant_frasm(assistant_text: str, context: str) -> str:
    """Extracts the single non-empty fenced `.frasm` block from an assistant turn."""
    matches = FENCED_FRASM_PATTERN.findall(assistant_text)
    if len(matches) != 1:
        raise AssertionError(
            f"Expected exactly 1 fenced ```frameassembly block in {context}, found {len(matches)}"
        )
    extracted = matches[0].strip()
    if not extracted:
        raise AssertionError(f"Empty fenced .frasm block in {context}")
    if "host " not in extracted or "capture" not in extracted:
        raise AssertionError(f"Assistant .frasm block missing host/capture structure in {context}")
    return extracted


def extract_assistant_frasm(assistant_text: str, expected_frasm: str, context: str) -> str:
    """Extracts the single fenced `.frasm` block from an assistant message and verifies parity."""
    extracted = extract_any_assistant_frasm(assistant_text, context)
    if extracted != expected_frasm.strip():
        raise AssertionError(f"Assistant fenced .frasm block mismatch in {context}")
    return extracted


def validate_sft_chatml_messages(
    messages: Any,
    expected_final_frasm: str,
    context: str,
    allow_5turn: bool = False,
) -> tuple[list[str], list[str], bool]:
    """Validates 3-turn or (when allowed) 5-turn SFT ChatML messages.

    Returns `(user_turns, assistant_frasm_blocks, is_5turn)`.
    """
    if not isinstance(messages, list):
        raise AssertionError(f"Expected ChatML message list in {context}, got {type(messages)}")
    if len(messages) == 3:
        contents = validate_chatml_list(messages, SFT_3TURN_ROLES, context)
        if len(contents[0].encode("utf-8")) > 160:
            raise AssertionError(f"Oversized system prompt in {context}")
        final_frasm = extract_assistant_frasm(contents[2], expected_final_frasm, context)
        return [contents[1]], [final_frasm], False
    if allow_5turn and len(messages) == 5:
        contents = validate_chatml_list(messages, SFT_5TURN_ROLES, context)
        if len(contents[0].encode("utf-8")) > 160:
            raise AssertionError(f"Oversized system prompt in {context}")
        asst_1_frasm = extract_any_assistant_frasm(contents[2], f"{context} (assistant_1)")
        validate_frasm_ips(asst_1_frasm, f"{context} (assistant_1)")
        final_frasm = extract_assistant_frasm(
            contents[4], expected_final_frasm, f"{context} (assistant_2)"
        )
        return [contents[1], contents[3]], [asst_1_frasm, final_frasm], True
    expected_desc = "3-turn or 5-turn" if allow_5turn else "3-turn"
    raise AssertionError(
        f"Expected {expected_desc} ChatML messages in {context}, got length {len(messages)}"
    )


def find_optional_cli_binary() -> str | None:
    """Locates an existing `frameassembly` binary for live assistant-block smoke compilation."""
    env_bin = os.environ.get("FRAMEASSEMBLY_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    exe_name = "frameassembly.exe" if os.name == "nt" else "frameassembly"
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / exe_name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("frameassembly")


def load_registry_protocols() -> set[str]:
    """Extracts all canonical protocol keywords from src/ast/registry/{l2,l3,l4,l7}.rs."""
    keywords: set[str] = set()
    for layer in ("l2", "l3", "l4", "l7"):
        source = (REGISTRY_DIR / f"{layer}.rs").read_text(encoding="utf-8")
        keywords.update(re.findall(r'keyword:\s*"([a-z0-9]+)"', source))
    if len(keywords) != EXPECTED_PROTOCOL_COUNT:
        raise AssertionError(
            f"Expected {EXPECTED_PROTOCOL_COUNT} protocols in registry/, found {len(keywords)}"
        )
    return keywords


def sha256_file(path: Path) -> str:
    """Computes the lowercase 64-character SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_simple_frontmatter(readme_text: str) -> str:
    """Extracts the YAML frontmatter block between the leading --- fences."""
    if not readme_text.startswith("---\n"):
        raise AssertionError("datasets/README.md is missing leading YAML frontmatter fence")
    end = readme_text.find("\n---\n", 4)
    if end == -1:
        raise AssertionError("datasets/README.md is missing closing YAML frontmatter fence")
    return readme_text[4:end]


def validate_splits() -> tuple[dict[str, tuple[int, int, str]], int]:
    """Validates all 13 JSONL splits, ChatML blocks, uniqueness, leakage isolation, and recall."""
    seen_ids: set[str] = set()
    train_prompts: set[str] = set()
    train_frasms: set[str] = set()
    train_hexes: set[str] = set()
    test_prompts: set[str] = set()
    test_frasms: set[str] = set()
    test_hexes: set[str] = set()
    split_protocols: dict[str, set[str]] = {}
    dpo_categories_by_split: dict[str, set[str]] = {}
    rlvr_families_by_split: dict[str, set[str]] = {}
    turn_counts_3: dict[str, int] = {}
    turn_counts_5: dict[str, int] = {}
    assistant_compile_samples: list[tuple[str, str]] = []
    file_stats: dict[str, tuple[int, int, str]] = {}
    total_records = 0

    for rel_path, spec in SPLIT_SPECS.items():
        path = DATASETS_ROOT / rel_path
        if not path.is_file():
            raise AssertionError(f"Missing JSONL split: {rel_path}")
        size_bytes = path.stat().st_size
        if size_bytes >= MAX_JSONL_BYTES:
            raise AssertionError(f"{rel_path} exceeds 35 MiB limit ({size_bytes} bytes)")
        check_no_nul_or_cr(path)
        file_sha = sha256_file(path)
        split_protocols[rel_path] = set()
        is_train = spec["split"] == "train"
        dst_prompts = train_prompts if is_train else test_prompts
        dst_frasms = train_frasms if is_train else test_frasms
        dst_hexes = train_hexes if is_train else test_hexes

        count = 0
        with path.open("r", encoding="utf-8") as handle:
            for line_num, raw_line in enumerate(handle, start=1):
                if not raw_line.strip():
                    raise AssertionError(f"{rel_path}:{line_num} is blank")
                record = json.loads(raw_line)
                if not isinstance(record, dict):
                    raise AssertionError(f"{rel_path}:{line_num} is not a JSON object")
                for field in spec["required"]:
                    if field not in record:
                        raise AssertionError(f"{rel_path}:{line_num} missing field '{field}'")
                    value = record[field]
                    if value is None or (isinstance(value, (str, list, dict)) and len(value) == 0):
                        raise AssertionError(f"{rel_path}:{line_num} has empty field '{field}'")

                record_id = record["id"]
                if record_id in seen_ids:
                    raise AssertionError(f"Duplicate id '{record_id}' in {rel_path}:{line_num}")
                seen_ids.add(record_id)

                cfg = spec["config"]
                if cfg == "text_to_frasm":
                    frasm = record["frasm"]
                    if len(record["first_frame_hex"]) > 512:
                        raise AssertionError(f"first_frame_hex > 512 chars in {record_id}")
                    usr_turns, asst_blocks, is_5turn = validate_sft_chatml_messages(
                        record["messages"],
                        frasm,
                        f"{rel_path}:{record_id}",
                        allow_5turn=True,
                    )
                    if is_5turn:
                        turn_counts_5[rel_path] = turn_counts_5.get(rel_path, 0) + 1
                        if turn_counts_5[rel_path] <= 8:
                            assistant_compile_samples.append(
                                (f"{rel_path}:{record_id} (assistant_1)", asst_blocks[0])
                            )
                    else:
                        turn_counts_3[rel_path] = turn_counts_3.get(rel_path, 0) + 1
                    if count < 8:
                        assistant_compile_samples.append(
                            (f"{rel_path}:{record_id}", asst_blocks[-1])
                        )
                    validate_frasm_ips(frasm, f"{rel_path}:{record_id}")
                    split_protocols[rel_path].update(record["protocols"])
                    dst_prompts.add(normalized_hash(record["instruction"]))
                    for u_turn in usr_turns:
                        dst_prompts.add(normalized_hash(u_turn))
                    dst_frasms.add(normalized_hash(frasm))
                    for a_blk in asst_blocks:
                        dst_frasms.add(normalized_hash(a_blk))
                    dst_hexes.add(normalized_hash(record["first_frame_hex"]))
                elif cfg == "pcap_decompile_and_redact":
                    counts = record["confidential_counts"]
                    for key in REQUIRED_CONFIDENTIAL_SUBFIELDS:
                        if key not in counts or not isinstance(counts[key], int):
                            raise AssertionError(f"Invalid confidential_counts.{key} in {record_id}")
                    if len(record["first_frame_hex"]) > 512:
                        raise AssertionError(f"first_frame_hex > 512 chars in {record_id}")
                    usr_turns, asst_blocks, _ = validate_sft_chatml_messages(
                        record["messages"],
                        record["redacted_frasm"],
                        f"{rel_path}:{record_id}",
                    )
                    if count < 8:
                        assistant_compile_samples.append(
                            (f"{rel_path}:{record_id}", asst_blocks[-1])
                        )
                    validate_frasm_ips(record["reversed_frasm"], f"{rel_path}:{record_id} (reversed)")
                    split_protocols[rel_path].update(record["protocols"])
                    dst_prompts.add(normalized_hash(record["instruction"]))
                    for u_turn in usr_turns:
                        dst_prompts.add(normalized_hash(u_turn))
                    dst_frasms.add(normalized_hash(record["reversed_frasm"]))
                    dst_frasms.add(normalized_hash(record["redacted_frasm"]))
                    dst_hexes.add(normalized_hash(record["first_frame_hex"]))
                elif cfg == "compiler_dpo_repair":
                    if not isinstance(record["compiler_help"], str) or not record["compiler_help"].strip():
                        raise AssertionError(f"Empty compiler_help in {record_id}")
                    dpo_categories_by_split.setdefault(rel_path, set()).add(record["error_category"])
                    validate_frasm_ips(record["chosen"], f"{rel_path}:{record_id} (chosen)")
                    validate_frasm_ips(record["rejected"], f"{rel_path}:{record_id} (rejected)")
                    split_protocols[rel_path].update(record["protocols"])
                    dst_prompts.add(normalized_hash(record["prompt"]))
                    dst_frasms.add(normalized_hash(record["chosen"]))
                    dst_frasms.add(normalized_hash(record["rejected"]))
                elif cfg == "frasm_edit_and_refactor":
                    if record["baseline_frasm"] == record["target_frasm"]:
                        raise AssertionError(f"No-op edit pair in {record_id}")
                    if record["packet_delta"] != record["target_packet_count"] - record["baseline_packet_count"]:
                        raise AssertionError(f"Bad packet_delta in {record_id}")
                    if record["wire_byte_delta"] != record["target_wire_bytes"] - record["baseline_wire_bytes"]:
                        raise AssertionError(f"Bad wire_byte_delta in {record_id}")
                    usr_turns, asst_blocks, is_5turn = validate_sft_chatml_messages(
                        record["messages"],
                        record["target_frasm"],
                        f"{rel_path}:{record_id}",
                        allow_5turn=True,
                    )
                    if is_5turn:
                        turn_counts_5[rel_path] = turn_counts_5.get(rel_path, 0) + 1
                        if turn_counts_5[rel_path] <= 8:
                            assistant_compile_samples.append(
                                (f"{rel_path}:{record_id} (assistant_1)", asst_blocks[0])
                            )
                    else:
                        turn_counts_3[rel_path] = turn_counts_3.get(rel_path, 0) + 1
                    if count < 8:
                        assistant_compile_samples.append(
                            (f"{rel_path}:{record_id}", asst_blocks[-1])
                        )
                    validate_frasm_ips(record["baseline_frasm"], f"{rel_path}:{record_id} (baseline)")
                    if record["edit_type"] != "confidentiality_scrub":
                        validate_frasm_ips(record["target_frasm"], f"{rel_path}:{record_id} (target)")
                    split_protocols[rel_path].update(record["protocols"])
                    dst_prompts.add(normalized_hash(record["instruction"]))
                    for u_turn in usr_turns:
                        dst_prompts.add(normalized_hash(u_turn))
                    dst_frasms.add(normalized_hash(record["baseline_frasm"]))
                    dst_frasms.add(normalized_hash(record["target_frasm"]))
                    for a_blk in asst_blocks:
                        dst_frasms.add(normalized_hash(a_blk))
                elif cfg == "wire_hex_to_frasm_and_summary":
                    if record["linktype"] not in (1, 276):
                        raise AssertionError(f"Unexpected linktype {record['linktype']} in {record_id}")
                    if len(record["frame_hex"]) > 768:
                        raise AssertionError(f"frame_hex > 768 chars in {record_id}")
                    summary = record["frame_summary"]
                    for key in REQUIRED_FRAME_SUMMARY_SUBFIELDS:
                        if key not in summary or not isinstance(summary[key], str) or not summary[key]:
                            raise AssertionError(f"Invalid frame_summary.{key} in {record_id}")
                    usr_turns, asst_blocks, _ = validate_sft_chatml_messages(
                        record["messages"],
                        record["decompiled_frasm"],
                        f"{rel_path}:{record_id}",
                    )
                    if count < 8:
                        assistant_compile_samples.append(
                            (f"{rel_path}:{record_id}", asst_blocks[-1])
                        )
                    validate_frasm_ips(record["decompiled_frasm"], f"{rel_path}:{record_id}")
                    split_protocols[rel_path].update(record["protocols"])
                    dst_prompts.add(normalized_hash(record["instruction"]))
                    for u_turn in usr_turns:
                        dst_prompts.add(normalized_hash(u_turn))
                    dst_frasms.add(normalized_hash(record["decompiled_frasm"]))
                    dst_hexes.add(normalized_hash(record["frame_hex"]))
                elif cfg == "rlvr_verifiable_tasks":
                    if record["difficulty"] not in ("easy", "medium", "hard"):
                        raise AssertionError(f"Invalid RLVR difficulty in {record_id}")
                    if record["task_family"] not in EXPECTED_RLVR_FAMILIES:
                        raise AssertionError(
                            f"Unexpected RLVR task_family {record['task_family']!r} in {record_id}"
                        )
                    rlvr_families_by_split.setdefault(rel_path, set()).add(record["task_family"])
                    sys_msg, usr_msg = validate_chatml_list(
                        record["prompt"],
                        ("system", "user"),
                        f"{rel_path}:{record_id} (prompt)",
                    )
                    if len(sys_msg.encode("utf-8")) > 160:
                        raise AssertionError(f"Oversized RLVR system prompt in {record_id}")
                    (asst_msg,) = validate_chatml_list(
                        record["completion"],
                        ("assistant",),
                        f"{rel_path}:{record_id} (completion)",
                    )
                    ref_frasm = record["reference_frasm"]
                    extracted = extract_assistant_frasm(
                        asst_msg, ref_frasm, f"{rel_path}:{record_id}"
                    )
                    if count < 12:
                        assistant_compile_samples.append((f"{rel_path}:{record_id}", extracted))
                    if len(record["reference_first_frame_hex"]) > 512:
                        raise AssertionError(
                            f"reference_first_frame_hex > 512 chars in {record_id}"
                        )
                    lts = record["expected_linktypes"]
                    if not isinstance(lts, list) or not all(lt in (1, 276) for lt in lts):
                        raise AssertionError(f"Invalid expected_linktypes {lts} in {record_id}")
                    if not isinstance(record["exact_packet_count"], int) or record["exact_packet_count"] < 1:
                        raise AssertionError(f"Invalid exact_packet_count in {record_id}")
                    if not isinstance(record["min_wire_bytes"], int) or record["min_wire_bytes"] < 14:
                        raise AssertionError(f"Invalid min_wire_bytes in {record_id}")
                    validate_frasm_ips(ref_frasm, f"{rel_path}:{record_id}")
                    split_protocols[rel_path].update(record["expected_protocols"])
                    dst_prompts.add(normalized_hash(usr_msg))
                    dst_frasms.add(normalized_hash(ref_frasm))
                    dst_hexes.add(normalized_hash(record["reference_first_frame_hex"]))
                elif cfg == "eval_benchmark":
                    ref = record["reference_frasm"]
                    if (
                        record["task_family"] != "pcap_decompile_and_redact"
                        and record["category"] != "eval_edit_confidentiality_scrub"
                    ):
                        validate_frasm_ips(ref, f"{rel_path}:{record_id}")
                    split_protocols[rel_path].update(record["expected_protocols"])
                    dst_prompts.add(normalized_hash(record["prompt"]))
                    dst_frasms.add(normalized_hash(ref))

                count += 1

        if count != spec["expected_count"]:
            raise AssertionError(
                f"{rel_path} count mismatch: expected {spec['expected_count']}, found {count}"
            )
        file_stats[rel_path] = (count, size_bytes, file_sha)
        total_records += count

    if total_records != EXPECTED_TOTAL_RECORDS:
        raise AssertionError(
            f"Expected {EXPECTED_TOTAL_RECORDS} total records, found {total_records}"
        )

    for multiturn_split in (
        "data/text_to_frasm/train.jsonl",
        "data/text_to_frasm/test.jsonl",
        "data/frasm_edit_and_refactor/train.jsonl",
        "data/frasm_edit_and_refactor/test.jsonl",
    ):
        c3 = turn_counts_3.get(multiturn_split, 0)
        c5 = turn_counts_5.get(multiturn_split, 0)
        if c3 <= 0 or c5 < 100:
            raise AssertionError(
                f"{multiturn_split} ChatML turn mix invalid: 3-turn={c3}, 5-turn={c5}"
            )

    for dpo_split in (
        "data/compiler_dpo_repair/train.jsonl",
        "data/compiler_dpo_repair/test.jsonl",
    ):
        missing_cats = REQUIRED_NEW_DPO_CATEGORIES - dpo_categories_by_split.get(dpo_split, set())
        if missing_cats:
            raise AssertionError(f"{dpo_split} missing DPO categories: {sorted(missing_cats)}")

    for rlvr_split in (
        "data/rlvr_verifiable_tasks/train.jsonl",
        "data/rlvr_verifiable_tasks/test.jsonl",
    ):
        missing_fams = EXPECTED_RLVR_FAMILIES - rlvr_families_by_split.get(rlvr_split, set())
        if missing_fams:
            raise AssertionError(f"{rlvr_split} missing RLVR task families: {sorted(missing_fams)}")

    prompt_overlap = train_prompts & test_prompts
    if prompt_overlap:
        raise AssertionError(f"Cross-split train/test prompt leakage: {len(prompt_overlap)} collisions")
    frasm_overlap = train_frasms & test_frasms
    if frasm_overlap:
        raise AssertionError(f"Cross-split train/test .frasm leakage: {len(frasm_overlap)} collisions")
    hex_overlap = train_hexes & test_hexes
    if hex_overlap:
        raise AssertionError(f"Cross-split train/test hex leakage: {len(hex_overlap)} collisions")

    expected_protocols = load_registry_protocols()
    for rel_path in SPLIT_SPECS:
        missing = sorted(expected_protocols - split_protocols[rel_path])
        if missing:
            raise AssertionError(
                f"{rel_path} missing {len(missing)}/{len(expected_protocols)} protocols: {missing[:15]}"
            )

    cli_bin = find_optional_cli_binary()
    if cli_bin is not None:
        with tempfile.TemporaryDirectory(prefix="fa_verify_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            in_path = tmp_root / "sample.frasm"
            out_path = tmp_root / "sample.pcapng"
            for label, snippet in assistant_compile_samples:
                if out_path.exists():
                    out_path.unlink()
                in_path.write_bytes(snippet.encode("utf-8"))
                proc = subprocess.run(
                    [cli_bin, str(in_path), "-o", str(out_path)],
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )
                if proc.returncode != 0 or not out_path.is_file() or out_path.stat().st_size == 0:
                    err_msg = proc.stderr.decode("utf-8", errors="replace")
                    raise AssertionError(
                        f"Assistant .frasm compile check failed for {label}:\n{err_msg}"
                    )

    return file_stats, total_records


def assert_structured_chatml_field(record_set: dict[str, Any], field_name: str, rs_id: str) -> None:
    """Asserts a Croissant RecordSet declares a repeated StructuredValue field with role/content."""
    fld = next((item for item in record_set.get("field", []) if item.get("name") == field_name), None)
    if fld is None:
        raise AssertionError(f"croissant.json RecordSet {rs_id!r} missing field {field_name!r}")
    if fld.get("dataType") != "sc:StructuredValue" or fld.get("repeated") is not True:
        raise AssertionError(
            f"croissant.json {rs_id}.{field_name} must declare sc:StructuredValue with repeated=true"
        )
    sub_names = {sub.get("name") for sub in fld.get("subField", [])}
    if sub_names != REQUIRED_CHATML_SUBFIELDS:
        raise AssertionError(
            f"croissant.json {rs_id}.{field_name} subFields mismatch: {sorted(sub_names)}"
        )


def validate_metadata(file_stats: dict[str, tuple[int, int, str]]) -> None:
    """Validates protocols.json, croissant.json, dataset-metadata.json, .zenodo.json, CITATION.cff, README.md."""
    for meta_file in (
        "protocols.json",
        "croissant.json",
        "dataset-metadata.json",
        ".zenodo.json",
        "CITATION.cff",
        "README.md",
        "LICENSE",
        "grammars/grammar.ebnf",
        "grammars/frameassembly.gbnf",
        "grammars/frameassembly.lark",
    ):
        path = DATASETS_ROOT / meta_file
        if not path.is_file():
            raise AssertionError(f"Missing datasets/{meta_file}")
        check_no_nul_or_cr(path)

    protocols_catalog = json.loads((DATASETS_ROOT / "protocols.json").read_text(encoding="utf-8"))
    if not isinstance(protocols_catalog, dict):
        raise AssertionError("datasets/protocols.json root must be a JSON object")
    if protocols_catalog.get("schema_version") != EXPECTED_PROTOCOLS_SCHEMA_VERSION:
        raise AssertionError(
            f"datasets/protocols.json schema_version != {EXPECTED_PROTOCOLS_SCHEMA_VERSION!r}: "
            f"{protocols_catalog.get('schema_version')!r}"
        )
    if protocols_catalog.get("frameassembly_version") != "4.0.0":
        raise AssertionError(
            f"datasets/protocols.json frameassembly_version != '4.0.0': "
            f"{protocols_catalog.get('frameassembly_version')!r}"
        )
    if protocols_catalog.get("release_date") != EXPECTED_RELEASE_DATE:
        raise AssertionError(
            f"datasets/protocols.json release_date != {EXPECTED_RELEASE_DATE!r}: "
            f"{protocols_catalog.get('release_date')!r}"
        )
    if protocols_catalog.get("prelude_flow_count") != EXPECTED_PRELUDE_FLOW_COUNT:
        raise AssertionError(
            f"datasets/protocols.json prelude_flow_count != {EXPECTED_PRELUDE_FLOW_COUNT}: "
            f"{protocols_catalog.get('prelude_flow_count')!r}"
        )
    prelude_flows = protocols_catalog.get("prelude_flows")
    if not isinstance(prelude_flows, list) or len(prelude_flows) != EXPECTED_PRELUDE_FLOW_COUNT:
        raise AssertionError(
            f"datasets/protocols.json expected {EXPECTED_PRELUDE_FLOW_COUNT} prelude_flows, "
            f"found {len(prelude_flows) if isinstance(prelude_flows, list) else type(prelude_flows)}"
        )
    seen_prelude_names: set[str] = set()
    for idx, entry in enumerate(prelude_flows):
        if not isinstance(entry, dict) or not REQUIRED_PRELUDE_FLOW_KEYS.issubset(entry.keys()):
            raise AssertionError(
                f"datasets/protocols.json prelude_flows[{idx}] missing required keys"
            )
        fname = entry["name"]
        if not isinstance(fname, str) or not fname or fname in seen_prelude_names:
            raise AssertionError(
                f"datasets/protocols.json invalid or duplicate prelude flow name {fname!r}"
            )
        seen_prelude_names.add(fname)
        if not isinstance(entry["params"], list) or not isinstance(entry["emitted_packets"], int):
            raise AssertionError(
                f"datasets/protocols.json prelude_flows[{idx}] invalid params or emitted_packets"
            )
    if protocols_catalog.get("datatype_count") != EXPECTED_DATATYPE_COUNT:
        raise AssertionError(
            f"datasets/protocols.json datatype_count != {EXPECTED_DATATYPE_COUNT}: "
            f"{protocols_catalog.get('datatype_count')!r}"
        )
    datatypes = protocols_catalog.get("datatypes")
    if not isinstance(datatypes, list) or len(datatypes) != EXPECTED_DATATYPE_COUNT:
        raise AssertionError(
            f"datasets/protocols.json expected {EXPECTED_DATATYPE_COUNT} datatypes, "
            f"found {len(datatypes) if isinstance(datatypes, list) else type(datatypes)}"
        )
    seen_datatype_names: set[str] = set()
    for idx, entry in enumerate(datatypes):
        if not isinstance(entry, dict) or not REQUIRED_DATATYPE_KEYS.issubset(entry.keys()):
            raise AssertionError(f"datasets/protocols.json datatypes[{idx}] missing required keys")
        dt_name = entry["name"]
        if not isinstance(dt_name, str) or not dt_name or dt_name in seen_datatype_names:
            raise AssertionError(
                f"datasets/protocols.json invalid or duplicate datatype name {dt_name!r}"
            )
        seen_datatype_names.add(dt_name)
        if not isinstance(entry["allows_random"], bool) or not isinstance(
            entry["allows_range"], bool
        ):
            raise AssertionError(
                f"datasets/protocols.json datatypes[{idx}] allows_random/allows_range must be bool"
            )
    if protocols_catalog.get("protocol_count") != EXPECTED_PROTOCOL_COUNT:
        raise AssertionError(
            f"datasets/protocols.json protocol_count != {EXPECTED_PROTOCOL_COUNT}: "
            f"{protocols_catalog.get('protocol_count')!r}"
        )
    catalog_entries = protocols_catalog.get("protocols")
    if not isinstance(catalog_entries, list) or len(catalog_entries) != EXPECTED_PROTOCOL_COUNT:
        raise AssertionError(
            f"datasets/protocols.json expected {EXPECTED_PROTOCOL_COUNT} protocol entries, "
            f"found {len(catalog_entries) if isinstance(catalog_entries, list) else type(catalog_entries)}"
        )
    seen_catalog_keywords: set[str] = set()
    for idx, entry in enumerate(catalog_entries):
        if not isinstance(entry, dict):
            raise AssertionError(f"datasets/protocols.json protocols[{idx}] is not a JSON object")
        kw = entry.get("keyword")
        if not isinstance(kw, str) or not kw:
            raise AssertionError(f"datasets/protocols.json protocols[{idx}] missing keyword")
        if kw in seen_catalog_keywords:
            raise AssertionError(f"datasets/protocols.json duplicate protocol keyword {kw!r}")
        seen_catalog_keywords.add(kw)
        spec_summary = entry.get("spec_summary")
        if not isinstance(spec_summary, str) or not spec_summary.strip():
            raise AssertionError(f"datasets/protocols.json {kw!r} has empty spec_summary")
        defaults = entry.get("defaults")
        if not isinstance(defaults, str) or not defaults.strip():
            raise AssertionError(f"datasets/protocols.json {kw!r} has empty defaults")
    expected_registry_keywords = load_registry_protocols()
    if seen_catalog_keywords != expected_registry_keywords:
        missing_kw = sorted(expected_registry_keywords - seen_catalog_keywords)
        extra_kw = sorted(seen_catalog_keywords - expected_registry_keywords)
        raise AssertionError(
            f"datasets/protocols.json registry parity mismatch: "
            f"missing={missing_kw[:15]}, extra={extra_kw[:15]}"
        )

    croissant = json.loads((DATASETS_ROOT / "croissant.json").read_text(encoding="utf-8"))
    if croissant.get("conformsTo") != "http://mlcommons.org/croissant/1.0":
        raise AssertionError("croissant.json does not declare Croissant 1.0 conformsTo")
    if croissant.get("datePublished") != EXPECTED_RELEASE_DATE:
        raise AssertionError(
            f"croissant.json datePublished != {EXPECTED_RELEASE_DATE!r}: {croissant.get('datePublished')!r}"
        )
    for rai_key in ("rai:dataCollection", "rai:dataUseCases", "rai:dataLimitations"):
        rai_val = croissant.get(rai_key)
        if not isinstance(rai_val, (str, list)) or len(rai_val) == 0:
            raise AssertionError(f"croissant.json missing or empty RAI property {rai_key!r}")

    context = croissant.get("@context", {})
    for key, expected in (
        ("rai", "http://mlcommons.org/croissant/RAI/"),
        ("recordSet", "cr:recordSet"),
        ("field", "cr:field"),
        ("subField", "cr:subField"),
        ("fileObject", "cr:fileObject"),
        ("fileSet", "cr:fileSet"),
        ("jsonPath", "cr:jsonPath"),
        ("extract", "cr:extract"),
    ):
        if context.get(key) != expected:
            raise AssertionError(f"croissant.json @context[{key!r}] != {expected!r}")
    if "dataType" not in context:
        raise AssertionError("croissant.json @context missing 'dataType'")

    distribution = croissant.get("distribution", [])
    file_objects = [item for item in distribution if item.get("@type") == "cr:FileObject"]
    file_sets = [item for item in distribution if item.get("@type") == "cr:FileSet"]
    if len(file_objects) != EXPECTED_SPLIT_COUNT or len(file_sets) != EXPECTED_FILESET_COUNT:
        raise AssertionError(
            f"Expected {EXPECTED_SPLIT_COUNT} FileObjects and {EXPECTED_FILESET_COUNT} FileSets "
            f"in croissant.json, found {len(file_objects)} and {len(file_sets)}"
        )
    for item in file_objects + file_sets:
        if item.get("encodingFormat") != "application/jsonlines":
            raise AssertionError(
                f"croissant.json encodingFormat != application/jsonlines for {item.get('@id')}"
            )
    for file_obj in file_objects:
        rel_path = file_obj["contentUrl"]
        if rel_path not in file_stats:
            raise AssertionError(f"Unexpected FileObject contentUrl: {rel_path}")
        _, expected_bytes, expected_sha = file_stats[rel_path]
        expected_size = f"{expected_bytes} B"
        if file_obj.get("contentSize") != expected_size:
            raise AssertionError(
                f"croissant.json contentSize mismatch for {rel_path}: "
                f"{file_obj.get('contentSize')} != {expected_size}"
            )
        if file_obj.get("sha256") != expected_sha:
            raise AssertionError(f"croissant.json sha256 mismatch for {rel_path}")

    record_sets = croissant.get("recordSet", [])
    if len(record_sets) != EXPECTED_CONFIG_COUNT:
        raise AssertionError(
            f"Expected {EXPECTED_CONFIG_COUNT} RecordSets in croissant.json, found {len(record_sets)}"
        )
    rs_by_id = {rs.get("@id"): rs for rs in record_sets}
    expected_configs = {spec["config"] for spec in SPLIT_SPECS.values()}
    if set(rs_by_id.keys()) != expected_configs:
        raise AssertionError(f"croissant.json RecordSet IDs mismatch: {sorted(rs_by_id.keys())}")

    for sft_cfg in (
        "text_to_frasm",
        "pcap_decompile_and_redact",
        "frasm_edit_and_refactor",
        "wire_hex_to_frasm_and_summary",
    ):
        assert_structured_chatml_field(rs_by_id[sft_cfg], "messages", sft_cfg)

    assert_structured_chatml_field(rs_by_id["rlvr_verifiable_tasks"], "prompt", "rlvr_verifiable_tasks")
    assert_structured_chatml_field(
        rs_by_id["rlvr_verifiable_tasks"], "completion", "rlvr_verifiable_tasks"
    )

    decompile_rs = rs_by_id["pcap_decompile_and_redact"]
    counts_field = next(
        (fld for fld in decompile_rs.get("field", []) if fld.get("name") == "confidential_counts"),
        None,
    )
    if counts_field is None:
        raise AssertionError("croissant.json missing confidential_counts field")
    if {sub.get("name") for sub in counts_field.get("subField", [])} != REQUIRED_CONFIDENTIAL_SUBFIELDS:
        raise AssertionError("croissant.json confidential_counts subFields mismatch")

    wire_rs = rs_by_id["wire_hex_to_frasm_and_summary"]
    summary_field = next(
        (fld for fld in wire_rs.get("field", []) if fld.get("name") == "frame_summary"),
        None,
    )
    if summary_field is None:
        raise AssertionError("croissant.json missing frame_summary field")
    if {sub.get("name") for sub in summary_field.get("subField", [])} != REQUIRED_FRAME_SUMMARY_SUBFIELDS:
        raise AssertionError("croissant.json frame_summary subFields mismatch")

    kaggle = json.loads((DATASETS_ROOT / "dataset-metadata.json").read_text(encoding="utf-8"))
    if kaggle.get("id") != "stevewinschel/frameassembly-ai-dataset":
        raise AssertionError("Invalid Kaggle dataset id")
    if kaggle.get("licenses") != [{"name": "MIT"}]:
        raise AssertionError("Invalid Kaggle licenses field")
    if not (6 <= len(kaggle.get("title", "")) <= 50):
        raise AssertionError("Kaggle title length must be 6..=50")
    if not (20 <= len(kaggle.get("subtitle", "")) <= 80):
        raise AssertionError("Kaggle subtitle length must be 20..=80")
    if "60K" not in kaggle.get("subtitle", ""):
        raise AssertionError(f"Kaggle subtitle should reference '60K': {kaggle.get('subtitle')!r}")
    kaggle_paths = {res.get("path") for res in kaggle.get("resources", [])}
    if kaggle_paths != set(SPLIT_SPECS.keys()):
        raise AssertionError("Kaggle dataset-metadata.json resources do not match 13 splits")

    zenodo = json.loads((DATASETS_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    if zenodo.get("upload_type") != "dataset" or zenodo.get("license") != "MIT":
        raise AssertionError("Invalid .zenodo.json upload_type or license")
    if zenodo.get("access_right") != "open":
        raise AssertionError("Invalid .zenodo.json access_right (expected 'open')")
    if zenodo.get("version") != "4.0.0":
        raise AssertionError("Invalid .zenodo.json version")
    if zenodo.get("publication_date") != EXPECTED_RELEASE_DATE:
        raise AssertionError(
            f"Invalid .zenodo.json publication_date: {zenodo.get('publication_date')!r}"
        )
    if zenodo.get("creators") != [{"name": "Winschel, Steve"}]:
        raise AssertionError("Invalid .zenodo.json creators")

    cff = (DATASETS_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    for needle in (
        "cff-version: 1.2.0",
        "type: dataset",
        'version: "4.0.0"',
        f'date-released: "{EXPECTED_RELEASE_DATE}"',
        "license: MIT",
    ):
        if needle not in cff:
            raise AssertionError(f"datasets/CITATION.cff missing '{needle}'")

    readme = (DATASETS_ROOT / "README.md").read_text(encoding="utf-8")
    for link in (
        "https://frameassembly-lang.dev/",
        "https://frameassembly-lang.dev/learn",
        "https://frameassembly-lang.dev/docs",
        "https://frameassembly-lang.dev/llms-full.txt",
    ):
        if link not in readme:
            raise AssertionError(f"datasets/README.md missing link '{link}'")
    for trainer_kw in ("SFTTrainer", "DPOTrainer", "GRPOTrainer"):
        if trainer_kw not in readme:
            raise AssertionError(f"datasets/README.md missing {trainer_kw} training snippet")
    frontmatter = parse_simple_frontmatter(readme)
    for needle in (
        "license: mit",
        'pretty_name: "FrameAssembly AI Dataset"',
        "10K<n<100K",
        "text-generation",
        "default: true",
        "configs:",
        "dataset_info:",
    ):
        if needle not in frontmatter:
            raise AssertionError(f"datasets/README.md frontmatter missing '{needle}'")

    configs_block, dataset_info_block = frontmatter.split("dataset_info:", 1)
    fm_configs = re.findall(r"^\s*-\s*config_name:\s*([a-z0-9_]+)\s*$", configs_block, flags=re.M)
    fm_info_configs = re.findall(r"^\s*-\s*config_name:\s*([a-z0-9_]+)\s*$", dataset_info_block, flags=re.M)
    if set(fm_configs) != expected_configs or len(fm_configs) != EXPECTED_CONFIG_COUNT:
        raise AssertionError(f"HF YAML configs mismatch: {fm_configs}")
    if set(fm_info_configs) != expected_configs or len(fm_info_configs) != EXPECTED_CONFIG_COUNT:
        raise AssertionError(f"HF YAML dataset_info configs mismatch: {fm_info_configs}")

    for rel_path, (count, size_bytes, _) in file_stats.items():
        if f"path: {rel_path}" not in configs_block:
            raise AssertionError(f"datasets/README.md configs missing path {rel_path}")
        if f"num_examples: {count}" not in dataset_info_block:
            raise AssertionError(f"datasets/README.md dataset_info missing num_examples {count}")
        if f"num_bytes: {size_bytes}" not in dataset_info_block:
            raise AssertionError(f"datasets/README.md dataset_info missing num_bytes {size_bytes}")


def main() -> int:
    """Runs all dataset verification checks and prints a concise summary."""
    file_stats, total_records = validate_splits()
    validate_metadata(file_stats)
    total_bytes = sum(size_bytes for _, size_bytes, _ in file_stats.values())
    max_split_bytes = max(size_bytes for _, size_bytes, _ in file_stats.values())
    print(
        f"OK: verified {total_records} records across {EXPECTED_CONFIG_COUNT} configs / "
        f"{EXPECTED_SPLIT_COUNT} JSONL splits ({total_bytes} bytes; largest split {max_split_bytes} bytes)"
    )
    print(
        f"OK: {EXPECTED_PROTOCOL_COUNT}/{EXPECTED_PROTOCOL_COUNT} stratified protocol recall in all "
        f"{EXPECTED_SPLIT_COUNT} individual splits"
    )
    print(
        "OK: valid 3-turn & 5-turn ChatML messages/prompt/completion roles & compilable assistant .frasm blocks"
    )
    print("OK: zero cross-split train/test/eval leakage (prompts, .frasm, hex)")
    print(
        f"OK: zero 0x00/0x0D bytes; protocols.json v{EXPECTED_PROTOCOLS_SCHEMA_VERSION} "
        f"({EXPECTED_PROTOCOL_COUNT} protocols, {EXPECTED_PRELUDE_FLOW_COUNT} prelude_flows, "
        f"{EXPECTED_DATATYPE_COUNT} datatypes), Croissant 1.0 + RAI, "
        f"Kaggle, Zenodo, CITATION.cff ({EXPECTED_RELEASE_DATE}), README.md"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
