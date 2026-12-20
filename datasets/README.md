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
  - dpo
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
    splits:
      - name: train
        num_bytes: 6166755
        num_examples: 5200
      - name: test
        num_bytes: 592777
        num_examples: 500
    download_size: 6759532
    dataset_size: 6759532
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
    splits:
      - name: train
        num_bytes: 4222321
        num_examples: 2025
      - name: test
        num_bytes: 468465
        num_examples: 225
    download_size: 4690786
    dataset_size: 4690786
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
        num_bytes: 2101362
        num_examples: 2025
      - name: test
        num_bytes: 233351
        num_examples: 225
    download_size: 2334713
    dataset_size: 2334713
  - config_name: eval_benchmark
    features:
      - name: id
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
        num_bytes: 381169
        num_examples: 350
    download_size: 381169
    dataset_size: 381169
---

# FrameAssembly AI Dataset (`v3.7.0`)

[**Website & Browser Playground**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**206-Protocol Docs**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**LLM Prompt Bundle (`llms-full.txt`)**](https://frameassembly-lang.dev/llms-full.txt) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly) • [**Crates.io**](https://crates.io/crates/frameassembly)

Compiler-verified synthetic dataset for networking and cybersecurity practitioners training or
evaluating LLMs on [FrameAssembly](https://frameassembly-lang.dev/) (`.frasm`,
`text/vnd.frameassembly`) across all **206 native Layer 2 through Layer 7 protocols** (`34` L2 /
`39` L3 / `5` L4 / `128` L7). Every valid `.frasm` example is parsed, semantically validated, and
compiled offline by FrameAssembly `v3.7.0`; every `rejected` DPO snippet genuinely
fails compilation with real `miette` diagnostics.

## Split Summary (`10550` records, `14166200` bytes JSONL)

| Config | Split | Examples | Bytes | File |
| :--- | :--- | ---: | ---: | :--- |
| `text_to_frasm` (default) | `train` | 5200 | 6166755 | `data/text_to_frasm/train.jsonl` |
| `text_to_frasm` | `test` | 500 | 592777 | `data/text_to_frasm/test.jsonl` |
| `pcap_decompile_and_redact` | `train` | 2025 | 4222321 | `data/pcap_decompile_and_redact/train.jsonl` |
| `pcap_decompile_and_redact` | `test` | 225 | 468465 | `data/pcap_decompile_and_redact/test.jsonl` |
| `compiler_dpo_repair` | `train` | 2025 | 2101362 | `data/compiler_dpo_repair/train.jsonl` |
| `compiler_dpo_repair` | `test` | 225 | 233351 | `data/compiler_dpo_repair/test.jsonl` |
| `eval_benchmark` | `test` | 350 | 381169 | `data/eval_benchmark/test.jsonl` |

## Loading with Hugging Face `datasets`

```python
from datasets import load_dataset

# Default configuration: text_to_frasm
text_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "text_to_frasm")
print(text_ds["train"][0]["frasm"])

# PCAPNG decompilation and 5-category confidentiality redaction
redact_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "pcap_decompile_and_redact")

# DPO compiler repair pairs (chosen vs. rejected + miette diagnostics)
dpo_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "compiler_dpo_repair")

# Held-out FrameAssembly-Eval benchmark (all 206 protocols + multi-protocol flows)
eval_ds = load_dataset("SteveWinschel/frameassembly-ai-dataset", "eval_benchmark", split="test")
```

## Constrained Decoding Grammars

Bundled grammar files live under `grammars/` for syntax-guaranteed `.frasm` generation:

- `grammars/grammar.ebnf` — ISO EBNF specification
- `grammars/frameassembly.gbnf` — `llama.cpp` GBNF grammar
- `grammars/frameassembly.lark` — `llguidance` / Lark grammar

```bash
# llama.cpp GBNF constrained decoding example
llama-cli -m model.gguf --grammar-file grammars/frameassembly.gbnf \
  -p "Write a .frasm program sending an ICMP echo request from 10.0.0.1 to 10.0.0.2."
```

```python
# llguidance / Lark grammar loading example
with open("grammars/frameassembly.lark", encoding="utf-8") as handle:
    lark_grammar = handle.read()
```

## Canonical `.frasm` Sample

```frameassembly
host sensor { ip 192.0.2.10 mac 00:50:56:00:01:02 }
host nms    { ip 192.0.2.50 mac 00:50:56:00:01:50 }

compile {
    sensor -> nms snmp2 trap community "ops" varbind 1.3.6.1.6.3.1.1.4.1.0 oidval 1.3.6.1.6.3.1.1.5.3 wait 5ms
    sensor -> nms syslog severity 3 facility 16 msg "uplink ge-0/0/1 down"
}
```

## Dataset Schemas

- **`text_to_frasm`**: `id`, `split`, `instruction`, `frasm`, `osi_layer` (`L2`/`L3`/`L4`/`L7`/`multi`), `protocols`, `packet_count`, `wire_bytes`, `packet_ladder`, `first_frame_hex` (capped at `512` hex chars).
- **`pcap_decompile_and_redact`**: `id`, `split`, `instruction`, `first_frame_hex`, `packet_count`, `packet_ladder`, `reversed_frasm`, `confidential_counts` (`ip_count`, `mac_and_l2_count`, `names_and_ids_count`, `credentials_count`, `payloads_and_bodies_count`), `redacted_frasm`, `protocols`.
- **`compiler_dpo_repair`**: `id`, `split`, `prompt`, `chosen`, `rejected`, `error_category`, `compiler_error`, `compiler_help`, `protocols`.
- **`eval_benchmark`**: `id`, `category`, `difficulty`, `prompt`, `expected_protocols`, `min_packets`, `reference_frasm`, `reference_packet_ladder`.

## Limitations & License

All captures and credentials in this dataset are synthetic and generated from RFC 1918 / RFC 5737
/ RFC 3849 documentation address ranges with no live production traffic. Released as a solo
hobby-project artifact on a best-effort basis under the [MIT License](LICENSE).

## Citation

```bibtex
@dataset{winschel2026frameassembly,
  author    = {Winschel, Steve},
  title     = {FrameAssembly AI Dataset},
  version   = {3.7.0},
  year      = {2026},
  publisher = {Hugging Face},
  url       = {https://huggingface.co/datasets/SteveWinschel/frameassembly-ai-dataset}
}
```
