#!/usr/bin/env python3
"""Optional helper to export datasets/data/**/*.jsonl splits to Parquet files."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = REPO_ROOT / "datasets" / "data"


def export_with_pyarrow(data_dir: Path, out_dir: Path) -> int:
    """Converts every JSONL file under data_dir into a sibling Parquet file under out_dir."""
    import pyarrow.json as pa_json  # type: ignore[import-not-found]
    import pyarrow.parquet as pa_parquet  # type: ignore[import-not-found]

    jsonl_files = sorted(data_dir.rglob("*.jsonl"))
    if not jsonl_files:
        print(f"No .jsonl files found under {data_dir}", file=sys.stderr)
        return 1

    for source in jsonl_files:
        relative = source.relative_to(data_dir)
        destination = (out_dir / relative).with_suffix(".parquet")
        destination.parent.mkdir(parents=True, exist_ok=True)
        table = pa_json.read_json(source)
        pa_parquet.write_table(table, destination, compression="zstd")
        print(f"Wrote {destination} ({table.num_rows} rows)")
    return 0


def main() -> int:
    """Parses CLI flags and runs optional Parquet conversion when pyarrow is available."""
    parser = argparse.ArgumentParser(
        description="Convert FrameAssembly JSONL splits to Parquet when pyarrow is installed."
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
            "pyarrow is not installed. To export local Parquet files, install it with:\n"
            "  python3 -m pip install pyarrow datasets\n"
            "Note: Hugging Face Hub automatically converts uploaded .jsonl files to Parquet."
        )
        return 0

    return export_with_pyarrow(args.input, args.output)


if __name__ == "__main__":
    sys.exit(main())
