#!/usr/bin/env python3
"""Stdlib-only validator for the generated FrameAssembly AI Dataset under datasets/."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys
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
    r'\b(?:ip|rdata|prefix|nexthop|nlri|withdraw|nasip|framedip|routerid|areaid|bgpid|vip|'
    r'agentip|ciaddr|yiaddr|siaddr|router|dnsserver|gateway|group|spa|senderip|tpa|targetip|'
    r'clientip|serverip|addr|rasaddr)\s+"?(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?"?\b'
)

IPV6_CONTEXT_PATTERN = re.compile(
    r'\b(?:ip|rdata|prefix|nexthop|nlri|withdraw|target|multicastaddr|addr|rasaddr|gateway)\s+'
    r'"?([0-9a-fA-F:]*:[0-9a-fA-F:]+)(?:/\d{1,3})?"?'
)

REQUIRED_CONFIDENTIAL_SUBFIELDS = {
    "ip_count",
    "mac_and_l2_count",
    "names_and_ids_count",
    "credentials_count",
    "payloads_and_bodies_count",
}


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

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASETS_ROOT = REPO_ROOT / "datasets"
REGISTRY_RS = REPO_ROOT / "src" / "ast" / "registry.rs"
MAX_JSONL_BYTES = 25 * 1024 * 1024
MIN_TOTAL_RECORDS = 10_000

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
        ],
        "config": "text_to_frasm",
        "split": "train",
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
        ],
        "config": "text_to_frasm",
        "split": "test",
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
        ],
        "config": "pcap_decompile_and_redact",
        "split": "train",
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
        ],
        "config": "pcap_decompile_and_redact",
        "split": "test",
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
    },
    "data/eval_benchmark/test.jsonl": {
        "required": [
            "id",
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
    },
}


def load_registry_protocols() -> set[str]:
    """Extracts all canonical protocol keywords from src/ast/registry.rs."""
    source = REGISTRY_RS.read_text(encoding="utf-8")
    start = source.index("pub const ALL_PROTOCOLS")
    end = source.index("];", start)
    keywords = set(re.findall(r'keyword:\s*"([a-z0-9]+)"', source[start:end]))
    if len(keywords) != 206:
        raise AssertionError(f"Expected 206 protocols in registry.rs, found {len(keywords)}")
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
    """Validates all 7 JSONL splits, uniqueness, non-empty fields, and protocol recall."""
    seen_ids: set[str] = set()
    t2f_frasm: set[str] = set()
    t2f_train_frasm: set[str] = set()
    eval_frasm: set[str] = set()
    t2f_protocols: set[str] = set()
    eval_protocols: set[str] = set()
    file_stats: dict[str, tuple[int, int, str]] = {}
    total_records = 0

    for rel_path, spec in SPLIT_SPECS.items():
        path = DATASETS_ROOT / rel_path
        if not path.is_file():
            raise AssertionError(f"Missing JSONL split: {rel_path}")
        size_bytes = path.stat().st_size
        if size_bytes >= MAX_JSONL_BYTES:
            raise AssertionError(f"{rel_path} exceeds 25 MB limit ({size_bytes} bytes)")
        file_sha = sha256_file(path)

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

                if spec["config"] == "text_to_frasm":
                    frasm = record["frasm"]
                    if frasm in t2f_frasm:
                        raise AssertionError(f"Duplicate frasm in text_to_frasm: {record_id}")
                    t2f_frasm.add(frasm)
                    if spec["split"] == "train":
                        t2f_train_frasm.add(frasm)
                    t2f_protocols.update(record["protocols"])
                    if len(record["first_frame_hex"]) > 512:
                        raise AssertionError(f"first_frame_hex > 512 chars in {record_id}")
                    validate_frasm_ips(frasm, f"{rel_path}:{record_id}")
                elif spec["config"] == "pcap_decompile_and_redact":
                    counts = record["confidential_counts"]
                    for key in (
                        "ip_count",
                        "mac_and_l2_count",
                        "names_and_ids_count",
                        "credentials_count",
                        "payloads_and_bodies_count",
                    ):
                        if key not in counts or not isinstance(counts[key], int):
                            raise AssertionError(f"Invalid confidential_counts.{key} in {record_id}")
                    if len(record["first_frame_hex"]) > 512:
                        raise AssertionError(f"first_frame_hex > 512 chars in {record_id}")
                    validate_frasm_ips(record["reversed_frasm"], f"{rel_path}:{record_id} (reversed)")
                elif spec["config"] == "compiler_dpo_repair":
                    validate_frasm_ips(record["chosen"], f"{rel_path}:{record_id} (chosen)")
                    validate_frasm_ips(record["rejected"], f"{rel_path}:{record_id} (rejected)")
                elif spec["config"] == "eval_benchmark":
                    ref = record["reference_frasm"]
                    if ref in eval_frasm:
                        raise AssertionError(f"Duplicate reference_frasm in eval_benchmark: {record_id}")
                    if ref in t2f_train_frasm:
                        raise AssertionError(f"Eval task {record_id} duplicates text_to_frasm/train.jsonl")
                    eval_frasm.add(ref)
                    eval_protocols.update(record["expected_protocols"])
                    validate_frasm_ips(ref, f"{rel_path}:{record_id}")

                count += 1
        file_stats[rel_path] = (count, size_bytes, file_sha)
        total_records += count

    if total_records < MIN_TOTAL_RECORDS:
        raise AssertionError(f"Expected >= {MIN_TOTAL_RECORDS} records, found {total_records}")

    expected_protocols = load_registry_protocols()
    missing_t2f = sorted(expected_protocols - t2f_protocols)
    missing_eval = sorted(expected_protocols - eval_protocols)
    if missing_t2f:
        raise AssertionError(f"text_to_frasm missing protocols: {missing_t2f}")
    if missing_eval:
        raise AssertionError(f"eval_benchmark missing protocols: {missing_eval}")

    return file_stats, total_records


def validate_metadata(file_stats: dict[str, tuple[int, int, str]]) -> None:
    """Validates croissant.json, dataset-metadata.json, .zenodo.json, CITATION.cff, and README.md."""
    croissant = json.loads((DATASETS_ROOT / "croissant.json").read_text(encoding="utf-8"))
    if croissant.get("conformsTo") != "http://mlcommons.org/croissant/1.0":
        raise AssertionError("croissant.json does not declare Croissant 1.0 conformsTo")
    context = croissant.get("@context", {})
    for key, expected in (
        ("recordSet", "cr:recordSet"),
        ("field", "cr:field"),
        ("subField", "cr:subField"),
    ):
        if context.get(key) != expected:
            raise AssertionError(f"croissant.json @context[{key!r}] != {expected!r}")
    if "dataType" not in context:
        raise AssertionError("croissant.json @context missing 'dataType'")

    distribution = croissant.get("distribution", [])
    file_objects = [item for item in distribution if item.get("@type") == "cr:FileObject"]
    file_sets = [item for item in distribution if item.get("@type") == "cr:FileSet"]
    if len(file_objects) != 7 or len(file_sets) != 3:
        raise AssertionError(
            f"Expected 7 FileObjects and 3 FileSets in croissant.json, found "
            f"{len(file_objects)} and {len(file_sets)}"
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
    if len(record_sets) != 4:
        raise AssertionError("Expected 4 RecordSets in croissant.json")
    decompile_rs = next((rs for rs in record_sets if rs.get("@id") == "pcap_decompile_and_redact"), None)
    if decompile_rs is None:
        raise AssertionError("croissant.json missing pcap_decompile_and_redact RecordSet")
    counts_field = next(
        (fld for fld in decompile_rs.get("field", []) if fld.get("name") == "confidential_counts"),
        None,
    )
    if counts_field is None:
        raise AssertionError("croissant.json missing confidential_counts field")
    sub_names = {sub.get("name") for sub in counts_field.get("subField", [])}
    if sub_names != REQUIRED_CONFIDENTIAL_SUBFIELDS:
        raise AssertionError(
            f"croissant.json confidential_counts subFields mismatch: {sorted(sub_names)}"
        )

    kaggle = json.loads((DATASETS_ROOT / "dataset-metadata.json").read_text(encoding="utf-8"))
    if kaggle.get("id") != "stevewinschel/frameassembly-ai-dataset":
        raise AssertionError("Invalid Kaggle dataset id")
    if kaggle.get("licenses") != [{"name": "MIT"}]:
        raise AssertionError("Invalid Kaggle licenses field")
    if not (6 <= len(kaggle.get("title", "")) <= 50):
        raise AssertionError("Kaggle title length must be 6..=50")
    if not (20 <= len(kaggle.get("subtitle", "")) <= 80):
        raise AssertionError("Kaggle subtitle length must be 20..=80")

    zenodo = json.loads((DATASETS_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    if zenodo.get("upload_type") != "dataset" or zenodo.get("license") != "MIT":
        raise AssertionError("Invalid .zenodo.json upload_type or license")
    if zenodo.get("access_right") != "open":
        raise AssertionError("Invalid .zenodo.json access_right (expected 'open')")
    if zenodo.get("version") != "3.7.0":
        raise AssertionError("Invalid .zenodo.json version")
    if zenodo.get("creators") != [{"name": "Winschel, Steve"}]:
        raise AssertionError("Invalid .zenodo.json creators")

    cff = (DATASETS_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    for needle in (
        "cff-version: 1.2.0",
        "type: dataset",
        'version: "3.7.0"',
        'date-released: "2026-12-20"',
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
    for rel_path, (count, size_bytes, _) in file_stats.items():
        if f"path: {rel_path}" not in frontmatter:
            raise AssertionError(f"datasets/README.md frontmatter missing path {rel_path}")
        if f"num_examples: {count}" not in frontmatter:
            raise AssertionError(f"datasets/README.md frontmatter missing num_examples {count}")
        if f"num_bytes: {size_bytes}" not in frontmatter:
            raise AssertionError(f"datasets/README.md frontmatter missing num_bytes {size_bytes}")

    for required_file in (
        "LICENSE",
        "grammars/grammar.ebnf",
        "grammars/frameassembly.gbnf",
        "grammars/frameassembly.lark",
    ):
        if not (DATASETS_ROOT / required_file).is_file():
            raise AssertionError(f"Missing datasets/{required_file}")


def main() -> int:
    """Runs all dataset verification checks and prints a concise summary."""
    file_stats, total_records = validate_splits()
    validate_metadata(file_stats)
    total_bytes = sum(size_bytes for _, size_bytes, _ in file_stats.values())
    print(f"OK: verified {total_records} records across 7 JSONL splits ({total_bytes} bytes)")
    print("OK: 206/206 protocol recall in text_to_frasm and eval_benchmark")
    print("OK: croissant.json, dataset-metadata.json, .zenodo.json, CITATION.cff, README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
