# FrameAssembly AI Dataset Generator

Offline, deterministic Rust generator, RLVR reward verifier, and publication scripts for the
**55,000-record** FrameAssembly AI Dataset (`datasets/`, `7` configs / `13` splits across all
`1,175` L2–L7 protocols). All generator code, reward functions, validators, and publish scripts stay
here under `contrib/datasets/` so `datasets/` remains a clean upload root.

## Contents

- `Cargo.toml` / `Cargo.lock` / `src/main.rs` — Standalone generator (`publish = false`) reusing
  `frameassembly` directly (`miette` + `sha2` only, zero extra network crates).
- `rlvr_reward.py` — Plug-and-play Hugging Face TRL `GRPOTrainer` reward functions
  (`format_reward_func`, `frasm_compiler_reward_func`) calling `frameassembly` safely via subprocess
  `stdin`/`stdout` (with temp-directory fallback) plus `--self-test` verification on
  `rlvr_verifiable_tasks/{train,test}.jsonl`.
- `verify_dataset.py` — Stdlib-only integrity checker verifying JSONL syntax, unique IDs, exact
  `55,000` rows across `7` configs / `13` splits (`< 35 MiB` each), native ChatML `messages` /
  `prompt` / `completion` schemas and compilable assistant `.frasm` blocks, stratified
  `1,175/1,175` protocol recall in **every** individual split, zero cross-split train/test/eval
  leakage, expanded DPO error categories and non-empty `compiler_help`, zero `0x00`/`0x0D` bytes,
  `croissant.json` `1.0` + RAI vocabulary + SHA-256 digests, HF YAML `configs` parity, and
  `2026-12-24` release dates.
- `export_parquet.py` — Optional `.jsonl` -> `.parquet` helper for all `7` configs / `13` splits
  when `pyarrow` is installed.
- `publish.sh` — Dry-run-by-default uploader for Hugging Face Hub, Kaggle, and Zenodo `.zip`
  archival (requires `--execute` to run).

## Quick Workflow

```bash
# 1. Regenerate all 7 configs / 13 JSONL splits and exact-metrics metadata under datasets/
cargo run --release --locked --manifest-path contrib/datasets/Cargo.toml

# 2. Validate generated splits, ChatML blocks, leakage isolation, and metadata manifests
python3 contrib/datasets/verify_dataset.py

# 3. Verify GRPOTrainer RLVR reward functions against positive and corrupted completions
python3 contrib/datasets/rlvr_reward.py --self-test

# 4. Preview upload commands (dry run)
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
