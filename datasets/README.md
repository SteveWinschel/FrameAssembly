---
language:
  - en
license: mit
pretty_name: "FrameAssembly AI Dataset"
size_categories:
  - 10K<n<100K
task_categories:
  - text-generation
tags:
  - frameassembly
  - frasm
  - networking
  - cybersecurity
  - pcap
  - pcapng
  - wireshark
  - code-generation
  - chatml
  - sft
  - dpo
  - rlvr
  - grpo
  - synthetic
configs:
  - config_name: text_to_frasm
    default: true
    data_files:
      - split: train
        path: data/text_to_frasm/train.jsonl
      - split: test
        path: data/text_to_frasm/test.jsonl
  - config_name: pcap_decompile_and_redact
    data_files:
      - split: train
        path: data/pcap_decompile_and_redact/train.jsonl
      - split: test
        path: data/pcap_decompile_and_redact/test.jsonl
  - config_name: compiler_dpo_repair
    data_files:
      - split: train
        path: data/compiler_dpo_repair/train.jsonl
      - split: test
        path: data/compiler_dpo_repair/test.jsonl
  - config_name: frasm_edit_and_refactor
    data_files:
      - split: train
        path: data/frasm_edit_and_refactor/train.jsonl
      - split: test
        path: data/frasm_edit_and_refactor/test.jsonl
  - config_name: wire_hex_to_frasm_and_summary
    data_files:
      - split: train
        path: data/wire_hex_to_frasm_and_summary/train.jsonl
      - split: test
        path: data/wire_hex_to_frasm_and_summary/test.jsonl
  - config_name: rlvr_verifiable_tasks
    data_files:
      - split: train
        path: data/rlvr_verifiable_tasks/train.jsonl
      - split: test
        path: data/rlvr_verifiable_tasks/test.jsonl
  - config_name: eval_benchmark
    data_files:
      - split: test
        path: data/eval_benchmark/test.jsonl
dataset_info:
  - config_name: text_to_frasm
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: instruction
        dtype: string
      - name: frasm
        dtype: string
      - name: osi_layer
        dtype: string
      - name: protocols
        sequence: string
      - name: packet_count
        dtype: int64
      - name: wire_bytes
        dtype: int64
      - name: packet_ladder
        dtype: string
      - name: first_frame_hex
        dtype: string
      - name: messages
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
    splits:
      - name: train
        num_bytes: 20876364
        num_examples: 12000
      - name: test
        num_bytes: 4302699
        num_examples: 2500
    download_size: 25179063
    dataset_size: 25179063
  - config_name: pcap_decompile_and_redact
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: instruction
        dtype: string
      - name: first_frame_hex
        dtype: string
      - name: packet_count
        dtype: int64
      - name: packet_ladder
        dtype: string
      - name: reversed_frasm
        dtype: string
      - name: confidential_counts
        struct:
          - name: ip_count
            dtype: int64
          - name: mac_and_l2_count
            dtype: int64
          - name: names_and_ids_count
            dtype: int64
          - name: credentials_count
            dtype: int64
          - name: payloads_and_bodies_count
            dtype: int64
      - name: redacted_frasm
        dtype: string
      - name: protocols
        sequence: string
      - name: messages
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
    splits:
      - name: train
        num_bytes: 21574135
        num_examples: 6500
      - name: test
        num_bytes: 5865344
        num_examples: 2000
    download_size: 27439479
    dataset_size: 27439479
  - config_name: compiler_dpo_repair
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: prompt
        dtype: string
      - name: chosen
        dtype: string
      - name: rejected
        dtype: string
      - name: error_category
        dtype: string
      - name: compiler_error
        dtype: string
      - name: compiler_help
        dtype: string
      - name: protocols
        sequence: string
    splits:
      - name: train
        num_bytes: 6878792
        num_examples: 6500
      - name: test
        num_bytes: 2092175
        num_examples: 2000
    download_size: 8970967
    dataset_size: 8970967
  - config_name: frasm_edit_and_refactor
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: edit_type
        dtype: string
      - name: instruction
        dtype: string
      - name: baseline_frasm
        dtype: string
      - name: target_frasm
        dtype: string
      - name: protocols
        sequence: string
      - name: baseline_packet_count
        dtype: int64
      - name: target_packet_count
        dtype: int64
      - name: packet_delta
        dtype: int64
      - name: baseline_wire_bytes
        dtype: int64
      - name: target_wire_bytes
        dtype: int64
      - name: wire_byte_delta
        dtype: int64
      - name: messages
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
    splits:
      - name: train
        num_bytes: 8101373
        num_examples: 5500
      - name: test
        num_bytes: 2975552
        num_examples: 2000
    download_size: 11076925
    dataset_size: 11076925
  - config_name: wire_hex_to_frasm_and_summary
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: instruction
        dtype: string
      - name: linktype
        dtype: int64
      - name: wire_bytes
        dtype: int64
      - name: frame_hex_truncated
        dtype: bool
      - name: frame_hex
        dtype: string
      - name: decompiled_frasm
        dtype: string
      - name: frame_summary
        struct:
          - name: endpoints
            dtype: string
          - name: protocol
            dtype: string
          - name: summary
            dtype: string
      - name: protocols
        sequence: string
      - name: messages
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
    splits:
      - name: train
        num_bytes: 8509433
        num_examples: 5000
      - name: test
        num_bytes: 3388508
        num_examples: 2000
    download_size: 11897941
    dataset_size: 11897941
  - config_name: rlvr_verifiable_tasks
    features:
      - name: id
        dtype: string
      - name: split
        dtype: string
      - name: task_family
        dtype: string
      - name: difficulty
        dtype: string
      - name: prompt
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
      - name: completion
        list:
          - name: role
            dtype: string
          - name: content
            dtype: string
      - name: expected_protocols
        sequence: string
      - name: required_modifiers
        sequence: string
      - name: expected_linktypes
        sequence: int64
      - name: exact_packet_count
        dtype: int64
      - name: min_wire_bytes
        dtype: int64
      - name: reference_frasm
        dtype: string
      - name: reference_first_frame_hex
        dtype: string
    splits:
      - name: train
        num_bytes: 8042799
        num_examples: 5000
      - name: test
        num_bytes: 3171566
        num_examples: 2000
    download_size: 11214365
    dataset_size: 11214365
  - config_name: eval_benchmark
    features:
      - name: id
        dtype: string
      - name: task_family
        dtype: string
      - name: category
        dtype: string
      - name: difficulty
        dtype: string
      - name: prompt
        dtype: string
      - name: expected_protocols
        sequence: string
      - name: min_packets
        dtype: int64
      - name: reference_frasm
        dtype: string
      - name: reference_packet_ladder
        dtype: string
    splits:
      - name: test
        num_bytes: 2354460
        num_examples: 2000
    download_size: 2354460
    dataset_size: 2354460
---

# FrameAssembly AI Dataset (`v3.8.0`)

[**Website & Browser Playground**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**1,175-Protocol Docs**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**LLM Prompt Bundle (`llms-full.txt`)**](https://frameassembly-lang.dev/llms-full.txt) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly) • [**Crates.io**](https://crates.io/crates/frameassembly)

Compiler-verified synthetic dataset for networking and cybersecurity practitioners training or
evaluating LLMs on [FrameAssembly](https://frameassembly-lang.dev/) (`.frasm`,
`text/vnd.frameassembly`) across all **1,175 native Layer 2 through Layer 7 protocols** (`221` L2 /
`138` L3 / `8` L4 / `808` L7), with **stratified `1,175/1,175` protocol recall in every individual
split across all 7 configs (`13` splits)** and **strict zero cross-split train/test/eval leakage**
across normalized prompts, `.frasm` outputs, and hex inputs.

## Split Summary (`55000` records, `98133200` bytes JSONL)

| Config | Split | Examples | Bytes | File |
| :--- | :--- | ---: | ---: | :--- |
| `text_to_frasm` (default) | `train` | 12000 | 20876364 | `data/text_to_frasm/train.jsonl` |
| `text_to_frasm` | `test` | 2500 | 4302699 | `data/text_to_frasm/test.jsonl` |
| `pcap_decompile_and_redact` | `train` | 6500 | 21574135 | `data/pcap_decompile_and_redact/train.jsonl` |
| `pcap_decompile_and_redact` | `test` | 2000 | 5865344 | `data/pcap_decompile_and_redact/test.jsonl` |
| `compiler_dpo_repair` | `train` | 6500 | 6878792 | `data/compiler_dpo_repair/train.jsonl` |
| `compiler_dpo_repair` | `test` | 2000 | 2092175 | `data/compiler_dpo_repair/test.jsonl` |
| `frasm_edit_and_refactor` | `train` | 5500 | 8101373 | `data/frasm_edit_and_refactor/train.jsonl` |
| `frasm_edit_and_refactor` | `test` | 2000 | 2975552 | `data/frasm_edit_and_refactor/test.jsonl` |
| `wire_hex_to_frasm_and_summary` | `train` | 5000 | 8509433 | `data/wire_hex_to_frasm_and_summary/train.jsonl` |
| `wire_hex_to_frasm_and_summary` | `test` | 2000 | 3388508 | `data/wire_hex_to_frasm_and_summary/test.jsonl` |
| `rlvr_verifiable_tasks` | `train` | 5000 | 8042799 | `data/rlvr_verifiable_tasks/train.jsonl` |
| `rlvr_verifiable_tasks` | `test` | 2000 | 3171566 | `data/rlvr_verifiable_tasks/test.jsonl` |
| `eval_benchmark` | `test` | 2000 | 2354460 | `data/eval_benchmark/test.jsonl` |

## Loading with Hugging Face `datasets`

```python
from datasets import load_dataset

# Default configuration: text_to_frasm (includes native ChatML `messages`)
text_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "text_to_frasm")

# Multi-linktype PCAPNG decompilation and 5-category confidentiality redaction
redact_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "pcap_decompile_and_redact")

# DPO compiler repair pairs (chosen vs. rejected + non-empty miette help hints)
dpo_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "compiler_dpo_repair")

# Baseline-to-target .frasm editing and refactoring with frame/byte deltas
edit_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "frasm_edit_and_refactor")

# Bounded raw wire frame hex to .frasm + structured FrameSummary
hex_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "wire_hex_to_frasm_and_summary")

# Conversational RLVR tasks with verifiable compiler kwargs for TRL GRPOTrainer
rlvr_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "rlvr_verifiable_tasks")

# Held-out multi-task FrameAssembly-Eval benchmark (all 1,175 protocols)
eval_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "eval_benchmark", split="test")
```

## Training with Hugging Face TRL (`SFTTrainer`, `DPOTrainer`, `GRPOTrainer`)

```python
from datasets import load_dataset
from trl import DPOConfig, DPOTrainer, GRPOConfig, GRPOTrainer, SFTConfig, SFTTrainer

# 1. Supervised Fine-Tuning (SFT) directly on native ChatML `messages`
sft_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "text_to_frasm")
sft_trainer = SFTTrainer(
    model="Qwen/Qwen2.5-Coder-7B-Instruct",
    args=SFTConfig(output_dir="frasm-sft", max_length=2048),
    train_dataset=sft_ds["train"],
    eval_dataset=sft_ds["test"],
)

# 2. Direct Preference Optimization (DPO) on real compiler diagnostics
dpo_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "compiler_dpo_repair")
dpo_trainer = DPOTrainer(
    model="Qwen/Qwen2.5-Coder-7B-Instruct",
    args=DPOConfig(output_dir="frasm-dpo", beta=0.1),
    train_dataset=dpo_ds["train"],
    eval_dataset=dpo_ds["test"],
)

# 3. Reinforcement Learning with Verifiable Rewards (RLVR) via `frameassembly` CLI
# Use `contrib/datasets/rlvr_reward.py` from the FrameAssembly GitHub repository:
from rlvr_reward import format_reward_func, frasm_compiler_reward_func

rlvr_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "rlvr_verifiable_tasks")
grpo_trainer = GRPOTrainer(
    model="Qwen/Qwen2.5-Coder-7B-Instruct",
    reward_funcs=[format_reward_func, frasm_compiler_reward_func],
    args=GRPOConfig(output_dir="frasm-grpo-rlvr", num_generations=4),
    train_dataset=rlvr_ds["train"],
    eval_dataset=rlvr_ds["test"],
)
```

## Example Compiler-Verified `.frasm` Program

```frameassembly
host client { ip 192.0.2.10 mac 00:50:56:00:01:10 }
host server { ip 192.0.2.20 mac 00:50:56:00:01:20 }

compile {
    client -> server tls clienthello sni "pqc.corp.example" keyshare "x25519mlkem768" wait 5ms
    client <- server tls serverhello keyshare "x25519mlkem768"
}
```

## Constrained Decoding Grammars

Bundled grammar files live under `grammars/` for syntax-guaranteed `.frasm` generation:

- `grammars/grammar.ebnf` — ISO EBNF specification
- `grammars/frameassembly.gbnf` — `llama.cpp` GBNF grammar
- `grammars/frameassembly.lark` — `llguidance` / Lark grammar

## Dataset Schemas

- **`text_to_frasm`**: `id`, `split`, `instruction`, `frasm`, `osi_layer`, `protocols`, `packet_count`, `wire_bytes`, `packet_ladder`, `first_frame_hex` (capped at `512` hex chars), `messages` (ChatML `system`/`user`/`assistant`).
- **`pcap_decompile_and_redact`**: `id`, `split`, `instruction`, `first_frame_hex`, `packet_count`, `packet_ladder`, `reversed_frasm`, `confidential_counts` (`ip_count`, `mac_and_l2_count`, `names_and_ids_count`, `credentials_count`, `payloads_and_bodies_count`), `redacted_frasm`, `protocols`, `messages`.
- **`compiler_dpo_repair`**: `id`, `split`, `prompt`, `chosen`, `rejected`, `error_category` (including `bare_flag_unexpected_arg`, `multi_arg_modifier_arity`, `wave3_semantic_bounds`), `compiler_error`, `compiler_help`, `protocols`.
- **`frasm_edit_and_refactor`**: `id`, `split`, `edit_type`, `instruction`, `baseline_frasm`, `target_frasm`, `protocols`, `baseline_packet_count`, `target_packet_count`, `packet_delta`, `baseline_wire_bytes`, `target_wire_bytes`, `wire_byte_delta`, `messages`.
- **`wire_hex_to_frasm_and_summary`**: `id`, `split`, `instruction`, `linktype` (`1` Ethernet, `276` `LINUX_SLL2`), `wire_bytes`, `frame_hex_truncated`, `frame_hex` (capped at `768` hex chars), `decompiled_frasm`, `frame_summary` (`endpoints`, `protocol`, `summary`), `protocols`, `messages`.
- **`rlvr_verifiable_tasks`**: `id`, `split`, `task_family`, `difficulty`, `prompt` (ChatML `system`/`user`), `completion` (ChatML `assistant`), `expected_protocols`, `required_modifiers`, `expected_linktypes`, `exact_packet_count`, `min_wire_bytes`, `reference_frasm`, `reference_first_frame_hex` (capped at `512` hex chars).
- **`eval_benchmark`**: `id`, `task_family`, `category`, `difficulty`, `prompt`, `expected_protocols`, `min_packets`, `reference_frasm`, `reference_packet_ladder`.

## Limitations & License

All captures and credentials in this dataset are synthetic and generated from RFC 1918 / RFC 5737
/ RFC 3849 documentation address ranges with no live production traffic. Released as a solo
hobby-project artifact on a best-effort basis under the [MIT License](LICENSE).

## Citation

```bibtex
@dataset{winschel2026frameassembly,
  author    = {Winschel, Steve},
  title     = {FrameAssembly AI Dataset},
  version   = {3.8.0},
  year      = {2026},
  publisher = {Hugging Face},
  url       = {https://huggingface.co/datasets/SteveWinschel/frameassembly-ai-dataset}
}
```
