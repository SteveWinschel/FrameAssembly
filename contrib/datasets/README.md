# FrameAssembly AI Dataset Generator

Offline, deterministic Rust generator, graded RLVR reward verifier, and publication scripts for the
**60,000-record** FrameAssembly AI Dataset (`datasets/`, `7` configs / `13` splits + `protocols.json`
across all `1,175` L2–L7 protocols). All generator code, reward functions, validators, and publish
scripts stay here under `contrib/datasets/` so `datasets/` remains a clean upload root.

## Contents

- `Cargo.toml` / `Cargo.lock` / `src/main.rs` — Standalone deterministic generator (`publish = false`)
  reusing `frameassembly` directly (`miette` + `sha2` only, zero extra network crates):
  - Parses `llms-full.txt` Section 2 against `ALL_PROTOCOLS` to emit `datasets/protocols.json`
    (`schema_version: "1.1"`: `1,175` typed protocol and modifier schemas with arities,
    placeholders, transport rules, and wire defaults, plus `16` automatic `prelude_flows` and `15`
    flow `datatypes`) and synthesize compiler-verified non-default modifiers across
    **`1,175 / 1,175`** protocols.
  - Emits native **3-turn and 5-turn multi-turn** ChatML `messages` conversations (`system`, `user`, `assistant`, and iterative `user`/`assistant` refinement dialogues on `text_to_frasm` and `frasm_edit_and_refactor`) across
    SFT splits (`text_to_frasm`, `pcap_decompile_and_redact`, `frasm_edit_and_refactor`,
    `wire_hex_to_frasm_and_summary`) with every assistant `.frasm` block compiler-verified and
    leakage-guarded.
  - Synthesizes protocol-specific LLM modifier hallucinations and `v4_structural_migration`
    upgrade pairs for `compiler_dpo_repair` (`bare_flag_unexpected_arg`, `underscore_modifier`,
    `multi_arg_modifier_arity`, `out_of_range_numeric_or_enum`, `invalid_transport_override`,
    `wave3_semantic_bounds`, and `v4_structural_migration`), guaranteeing a real failing diagnostic
    with non-empty `compiler_help` on every DPO row.
- `rlvr_reward.py` — Plug-and-play Hugging Face TRL `GRPOTrainer` reward functions
  (`format_reward_func`, `frasm_compiler_reward_func`) calling the `frameassembly` CLI safely via
  subprocess with **dense graded partial credit (`0.0..1.0`)** across compilation, protocol recall,
  required modifiers, linktypes, packet count, wire byte floor, and `frameassembly reverse`
  roundtrip (`strict_binary=True` optional for pure `pass@1` evaluation), plus `--self-test`.
- `verify_dataset.py` — Stdlib-only integrity checker verifying JSONL syntax, unique IDs, exact
  `60,000` rows across `7` configs / `13` splits (`< 35 MiB` each), native 3-turn and 5-turn multi-turn ChatML
  `messages` schemas and compilable assistant `.frasm` blocks, stratified `1,175/1,175` protocol
  recall in **every** individual split, zero cross-split train/test/eval leakage, expanded DPO
  modifier-hallucination and `v4_structural_migration` categories with non-empty `compiler_help`,
  `datasets/protocols.json` `1.1` parity (`1,175` protocols, `16` `prelude_flows`, `15`
  `datatypes`), `ip random <cidr>` / `random { ip <cidr> }` allowlists, zero `0x00`/`0x0D` bytes,
  `croissant.json` `1.0` + RAI vocabulary + SHA-256 digests, HF YAML `configs` parity, and
  `2027-01-01` release dates.
- `export_parquet.py` — Optional `.jsonl` -> `.parquet` helper for all `7` configs / `13` splits
  when `pyarrow` is installed.
- `publish.sh` — Dry-run-by-default uploader for Hugging Face Hub, Kaggle, and Zenodo `.zip`
  archival (bundles `protocols.json` and `grammars/`; requires `--execute` to run).

## Quick Workflow

```bash
# 1. Regenerate all 7 configs / 13 JSONL splits, protocols.json, and metadata under datasets/
cargo run --release --locked --jobs 2 --manifest-path contrib/datasets/Cargo.toml
rm -rf contrib/datasets/target

# 2. Validate generated splits, ChatML blocks, protocols.json, leakage, and manifests
python3 contrib/datasets/verify_dataset.py

# 3. Verify graded (0.0..1.0) and strict_binary GRPOTrainer RLVR rewards against positive & corrupted completions
python3 contrib/datasets/rlvr_reward.py --self-test

# 4. Preview upload commands (dry run)
bash contrib/datasets/publish.sh
```

## Example Generated `.frasm` Snippet

```frameassembly
host sensor { ip 192.0.2.10 mac 00:50:56:00:01:02 }
host nms    { ip 192.0.2.50 mac 00:50:56:00:01:50 }

capture {
    sensor -> nms icmp echorequest wait 5ms
    sensor <- nms icmp echoreply
}
```
