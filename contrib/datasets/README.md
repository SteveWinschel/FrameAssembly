# FrameAssembly AI Dataset Generator

Offline, deterministic Rust generator and publication scripts for the FrameAssembly AI Dataset
(`datasets/`). All generator code, validators, and publish scripts stay here under
`contrib/datasets/` so `datasets/` remains a clean upload root.

## Contents

- `Cargo.toml` / `Cargo.lock` / `src/main.rs` — Standalone generator (`publish = false`) reusing
  `frameassembly` directly (`miette` + `sha2` only, zero extra network crates).
- `verify_dataset.py` — Stdlib-only integrity checker verifying JSONL syntax, unique IDs, `206/206`
  protocol recall, `croissant.json` sizes/SHA-256 digests, and manifest schemas.
- `export_parquet.py` — Optional `.jsonl` -> `.parquet` helper when `pyarrow` is installed.
- `publish.sh` — Dry-run-by-default uploader for Hugging Face Hub, Kaggle, and Zenodo `.zip`
  archival (requires `--execute` to run).

## Quick Workflow

```bash
# 1. Regenerate all JSONL splits and exact-metrics metadata under datasets/
cargo run --release --offline --manifest-path contrib/datasets/Cargo.toml

# 2. Validate generated splits and metadata manifests
python3 contrib/datasets/verify_dataset.py

# 3. Preview upload commands (dry run)
bash contrib/datasets/publish.sh
```

## Example Generated `.frasm` Snippet

```frameassembly
host sensor { ip 192.0.2.10 mac 00:50:56:00:01:02 }
host nms    { ip 192.0.2.50 mac 00:50:56:00:01:50 }

compile {
    sensor -> nms icmp echorequest wait 5ms
    sensor <- nms icmp echoreply
}
```
