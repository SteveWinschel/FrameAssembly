#!/usr/bin/env python3
"""Optional helper to export all 7 configs / 13 JSONL splits under datasets/data/ to Parquet."""

from __future__ import annotations

import argparse
import inspect
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = REPO_ROOT / "datasets" / "data"

EXPECTED_SPLITS: tuple[str, ...] = (
    "text_to_frasm/train.jsonl",
    "text_to_frasm/test.jsonl",
    "pcap_decompile_and_redact/train.jsonl",
    "pcap_decompile_and_redact/test.jsonl",
    "compiler_dpo_repair/train.jsonl",
    "compiler_dpo_repair/test.jsonl",
    "frasm_edit_and_refactor/train.jsonl",
    "frasm_edit_and_refactor/test.jsonl",
    "wire_hex_to_frasm_and_summary/train.jsonl",
    "wire_hex_to_frasm_and_summary/test.jsonl",
    "rlvr_verifiable_tasks/train.jsonl",
    "rlvr_verifiable_tasks/test.jsonl",
    "eval_benchmark/test.jsonl",
)


def export_with_pyarrow(data_dir: Path, out_dir: Path) -> int:
    """Converts all 13 JSONL splits under data_dir into sibling Parquet files under out_dir."""
    import pyarrow.json as pa_json  # type: ignore[import-not-found]
    import pyarrow.parquet as pa_parquet  # type: ignore[import-not-found]

    missing = [rel for rel in EXPECTED_SPLITS if not (data_dir / rel).is_file()]
    if missing:
        print(f"Missing expected JSONL splits under {data_dir}: {missing}", file=sys.stderr)
        return 1

    for rel in EXPECTED_SPLITS:
        source = data_dir / rel
        destination = (out_dir / rel).with_suffix(".parquet")
        destination.parent.mkdir(parents=True, exist_ok=True)
        table = pa_json.read_json(source)
        write_kwargs: dict[str, object] = {
            "compression": "zstd",
            "write_page_index": True,
        }
        if "use_content_defined_chunking" in inspect.signature(pa_parquet.write_table).parameters:
            write_kwargs["use_content_defined_chunking"] = True
        pa_parquet.write_table(table, destination, **write_kwargs)
        print(f"Wrote {destination} ({table.num_rows} rows)")
    return 0


def main() -> int:
    """Parses CLI flags and runs optional Parquet conversion when pyarrow is available."""
    parser = argparse.ArgumentParser(
        description=(
            "Convert all 7 configs / 13 FrameAssembly JSONL splits to Parquet "
            "when pyarrow is installed."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Input directory containing JSONL splits (default: datasets/data)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "temp" / "datasets-parquet",
        help="Output directory for Parquet files (default: temp/datasets-parquet)",
    )
    args = parser.parse_args()

    try:
        import pyarrow  # noqa: F401
    except ImportError:
        print(
            "pyarrow is not installed. To export local Parquet files for all 7 configs / 13 splits, install it with:\n"
            "  python3 -m pip install pyarrow datasets\n"
            "Note: Hugging Face Hub automatically converts uploaded .jsonl files to Parquet."
        )
        return 0

    return export_with_pyarrow(args.input, args.output)


if __name__ == "__main__":
    sys.exit(main())
