//! Deterministic offline dataset generator for the FrameAssembly AI Dataset (`v4.0.0`).
//!
//! Emits `datasets/protocols.json` (`schema_version: "1.1"`: `1,175` typed protocol and modifier
//! schemas, `16` automatic `prelude_flows`, and `15` flow `datatypes`) alongside seven
//! compiler-verified configurations (`13` JSONL splits, `60,000` total records) under
//! `datasets/data/` covering all `1,175` native L2–L7 protocols (`221` L2 / `138` L3 / `8` L4 /
//! `808` L7) with `100%` (`1,175/1,175`) protocol-specific modifier synthesis, `100%` stratified
//! protocol recall in **every individual split**, and strict zero cross-split train↔test/eval
//! leakage across normalized prompts, `.frasm` outputs, and hex inputs:
//!
//! 1. `text_to_frasm` (`14,000` train / `3,000` test): Diverse practitioner, vibecoding, and v4.0.0
//!    prompts (`capture {}`, scoped `config {}`, `random {}`, flat `defaults {}`, direct `a..b`
//!    ranges, `iterations`, exact-copy `copies`, 15-type `flow`s incl. `protocol`/`duration`/
//!    `string`/bare `"hex"`, `typing explicit`, `host { ip random <cidr> mac <other_host> }`,
//!    automatic 16-flow prelude incl. dual-stack `ping` & `tcpreset`, `0`-arg/global-host flows,
//!    standalone `wait` + `h`/`d` units, RFC 3339 `capturestart`, `config { modules {} }` &
//!    `--save-key` context) paired with compiler-verified `.frasm` programs, packet ladders, capped
//!    first-frame hex, and native 3-turn and 5-turn multi-turn ChatML `messages`.
//! 2. `pcap_decompile_and_redact` (`6,500` train / `2,000` test): Multi-linktype PCAPNG captures
//!    (Ethernet + `LINUX_SLL2` MCTP), coalesced TCP/SCTP flows, `CHECKSUM_PARTIAL` (`nochecksum`),
//!    decompiled via `reverse_pcap_bytes`, inventoried, redacted across five categories, with ChatML `messages`.
//! 3. `compiler_dpo_repair` (`6,500` train / `2,000` test): Valid `chosen` `.frasm` paired with
//!    genuinely failing `rejected` `.frasm` (protocol-specific bare-flag, snake_case underscore,
//!    missing/multi-arg arity, out-of-range numeric/hex/enum, unsupported `transport`,
//!    `wave3_semantic_bounds`, and `v4_structural_migration` hallucinations) carrying real
//!    `miette::Diagnostic` errors and non-empty `compiler_help`.
//! 4. `frasm_edit_and_refactor` (`6,500` train / `2,500` test): Baseline `.frasm` + edit prompt
//!    (VLAN/QinQ/MPLS, transport switching, IP fragmentation, IDS faults, `flow`/`iterations`/
//!    `copies` refactor, scoped `config {}`, `typing explicit`, direct `a..b` ranges, automatic
//!    prelude adoption, `random` ranges, RFC 3339 `capturestart`, confidentiality scrub, TLS PQC /
//!    QoS upgrade) paired with verified target `.frasm`, deltas, and native 3-turn and 5-turn
//!    multi-turn ChatML `messages`.
//! 5. `wire_hex_to_frasm_and_summary` (`5,000` train / `2,000` test): Bounded raw wire frame hex
//!    paired with decompiled `.frasm`, structured `FrameSummary`, and ChatML `messages`.
//! 6. `rlvr_verifiable_tasks` (`5,500` train / `2,500` test): Conversational RLVR (`GRPOTrainer`)
//!    tasks with explicit verifiable constraints (`expected_protocols`, `required_modifiers`,
//!    `expected_linktypes`, `exact_packet_count`, `min_wire_bytes`) and verified ChatML `completion`.
//! 7. `eval_benchmark` (`2,000` test): Held-out multi-task evaluation suite spanning all task
//!    families and all `1,175` protocols.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use frameassembly::ast::registry::{ALL_PROTOCOLS, OsiLayer, ProtocolMeta, TransportClass};
use frameassembly::ast::{Protocol, TransportProto};
use frameassembly::backend::{CompileOptions, CompiledFrame, compile_program_with_options};
use frameassembly::inspect::{
    FrameSummary, format_packet_ladder_with_linktypes, inspect_frame_with_linktype,
};
use frameassembly::lexer::lex;
use frameassembly::linker::{PRELUDE_FLOW_METADATA, load_virtual_project};
use frameassembly::parser::{CompileLimits, parse_program, validate_semantics};
use frameassembly::pcap::{LINKTYPE_LINUX_SLL2, serialize_pcapng_with_linktypes};
use frameassembly::reverse::confidential::{
    ConfidentialInventory, ConfidentialOptions, apply_confidential_redaction,
    scan_confidential_inventory,
};
use frameassembly::reverse::reverse_pcap_bytes;
use miette::Diagnostic as _;
use sha2::{Digest as _, Sha256};

/// Dataset semantic version matching the FrameAssembly compiler release.
const DATASET_VERSION: &str = "4.0.0";

/// Release date recorded across dataset cards and citation manifests.
const RELEASE_DATE: &str = "2027-01-01";

/// Canonical Hugging Face dataset repository identifier.
const HF_REPO_ID: &str = "SteveWinschel/frameassembly-ai-dataset";

/// Canonical Kaggle dataset slug identifier.
const KAGGLE_DATASET_ID: &str = "stevewinschel/frameassembly-ai-dataset";

/// Fixed PRNG seed ensuring byte-identical generation across runs.
const GENERATOR_SEED: u64 = 0x4652_4153_4D5F_3338;

/// Deterministic 256-bit key passed to `apply_confidential_redaction`.
const DETERMINISTIC_REDACTION_KEY: [u8; 32] = [
    0x46, 0x52, 0x41, 0x53, 0x4D, 0x2D, 0x44, 0x41, 0x54, 0x41, 0x53, 0x45, 0x54, 0x2D, 0x33, 0x38,
    0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0x0F, 0xF0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1,
];

/// Maximum hex characters emitted for `first_frame_hex` (`256` wire bytes).
const MAX_FIRST_FRAME_HEX_CHARS: usize = 512;

/// Maximum hex characters emitted for `wire_hex_to_frasm_and_summary.frame_hex` (`384` wire bytes).
const MAX_WIRE_FRAME_HEX_CHARS: usize = 768;

/// Hard per-file JSONL byte ceiling (`35 MiB`).
const MAX_JSONL_BYTES: u64 = 35 * 1024 * 1024;

/// Target record count for `text_to_frasm/train.jsonl`.
const TEXT_TO_FRASM_TRAIN_COUNT: usize = 14_000;

/// Target record count for `text_to_frasm/test.jsonl`.
const TEXT_TO_FRASM_TEST_COUNT: usize = 3_000;

/// Target record count for `pcap_decompile_and_redact/train.jsonl`.
const DECOMPILE_TRAIN_COUNT: usize = 6_500;

/// Target record count for `pcap_decompile_and_redact/test.jsonl`.
const DECOMPILE_TEST_COUNT: usize = 2_000;

/// Target record count for `compiler_dpo_repair/train.jsonl`.
const DPO_TRAIN_COUNT: usize = 6_500;

/// Target record count for `compiler_dpo_repair/test.jsonl`.
const DPO_TEST_COUNT: usize = 2_000;

/// Target record count for `frasm_edit_and_refactor/train.jsonl`.
const EDIT_TRAIN_COUNT: usize = 6_500;

/// Target record count for `frasm_edit_and_refactor/test.jsonl`.
const EDIT_TEST_COUNT: usize = 2_500;

/// Target record count for `wire_hex_to_frasm_and_summary/train.jsonl`.
const WIRE_HEX_TRAIN_COUNT: usize = 5_000;

/// Target record count for `wire_hex_to_frasm_and_summary/test.jsonl`.
const WIRE_HEX_TEST_COUNT: usize = 2_000;

/// Target record count for `rlvr_verifiable_tasks/train.jsonl`.
const RLVR_TRAIN_COUNT: usize = 5_500;

/// Target record count for `rlvr_verifiable_tasks/test.jsonl`.
const RLVR_TEST_COUNT: usize = 2_500;

/// Target record count for `eval_benchmark/test.jsonl`.
const EVAL_BENCHMARK_COUNT: usize = 2_000;

/// Concise canonical system prompt for `text_to_frasm` ChatML `messages`.
const SYS_TEXT_TO_FRASM: &str = "You are a FrameAssembly (.frasm) v4.0.0 packet-capture compiler assistant. Emit valid strict-lowercase .frasm code.";

/// Concise canonical system prompt for `pcap_decompile_and_redact` ChatML `messages`.
const SYS_DECOMPILE_REDACT: &str = "You are a FrameAssembly (.frasm) v4.0.0 capture redaction assistant. Audit and redact confidential .frasm fields.";

/// Concise canonical system prompt for `frasm_edit_and_refactor` ChatML `messages`.
const SYS_EDIT_REFACTOR: &str = "You are a FrameAssembly (.frasm) v4.0.0 code refactoring assistant. Apply the requested edit and emit valid .frasm.";

/// Concise canonical system prompt for `wire_hex_to_frasm_and_summary` ChatML `messages`.
const SYS_WIRE_HEX: &str = "You are a FrameAssembly (.frasm) v4.0.0 packet dissector assistant. Decode wire hex into valid .frasm and summary.";

/// Concise canonical system prompt for `rlvr_verifiable_tasks` ChatML `prompt`.
const SYS_RLVR: &str = "You are a FrameAssembly (.frasm) v4.0.0 compiler assistant. Return valid .frasm in a ```frameassembly ... ``` block.";

/// Maximum retry attempts allowed when stratifying a single protocol.
const MAX_STRATIFY_TRIES: usize = 64;

/// All seven valid `.frasm` duration units accepted after `wait <u64>`.
const DURATION_UNITS: &[&str] = &["ns", "us", "ms", "s", "m", "h", "d"];

/// Host identifier pairs reserved exclusively for training splits.
const TRAIN_HOST_PAIRS: &[(&str, &str)] = &[
    ("client", "server"),
    ("sensor", "collector"),
    ("gateway", "firewall"),
    ("switch_a", "switch_b"),
    ("plc", "hmi"),
    ("rtu", "scada"),
    ("router_a", "router_b"),
    ("branch", "datacenter"),
    ("probe", "nms"),
    ("agent", "manager"),
    ("caller", "callee"),
    ("initiator", "target"),
    ("edge", "core"),
    ("workstation", "domain_ctrl"),
    ("gnb", "amf"),
    ("smf", "upf"),
];

/// Host identifier pairs reserved exclusively for test splits.
const TEST_HOST_PAIRS: &[(&str, &str)] = &[
    ("test_src", "test_dst"),
    ("peer_a", "peer_b"),
    ("node_x", "node_y"),
    ("lab_c", "lab_s"),
    ("ep_alpha", "ep_beta"),
    ("tx_host", "rx_host"),
    ("stage_a", "stage_b"),
    ("verify_a", "verify_b"),
];

/// Host identifier pairs reserved exclusively for `eval_benchmark`.
const EVAL_HOST_PAIRS: &[(&str, &str)] = &[
    ("eval_src", "eval_dst"),
    ("lab_alpha", "lab_beta"),
    ("bench_client", "bench_server"),
    ("qa_node_a", "qa_node_b"),
];

/// Vendor-OUI unicast MAC prefixes used for generated Ethernet endpoints.
const VENDOR_MAC_OUIS: &[[u8; 3]] = &[
    [0x00, 0x50, 0x56],
    [0x00, 0x0C, 0x29],
    [0x3C, 0xFD, 0xFE],
    [0x00, 0x1B, 0x17],
    [0xA4, 0x5E, 0x60],
    [0x00, 0x1A, 0x2B],
];

/// Internal domain suffixes reserved for training splits.
const TRAIN_DOMAINS: &[&str] = &[
    "corp.example",
    "lab.internal",
    "dc1.example.net",
    "ot.example.org",
];

/// Internal domain suffixes reserved for test splits.
const TEST_DOMAINS: &[&str] = &[
    "staging.example",
    "qa.internal",
    "verify.example.net",
    "testbed.example.org",
];

/// Internal domain suffixes reserved for `eval_benchmark`.
const EVAL_DOMAINS: &[&str] = &[
    "bench.example",
    "eval.internal",
    "holdout.example.net",
    "audit.example.org",
];

/// Realistic HTTP URI paths used across generated web and API captures.
const WEB_PATHS: &[&str] = &[
    "/healthz",
    "/api/v1/status",
    "/metrics",
    "/login",
    "/admin/config",
    "/v2/devices",
    "/telemetry/ingest",
    "/auth/token",
];

/// Realistic capture comments used for `comment "..."` modifiers.
const SAMPLE_COMMENTS: &[&str] = &[
    "baseline lab probe",
    "qos queue verification",
    "firewall acl smoke test",
    "ids signature check",
    "failover heartbeats",
    "maintenance window trace",
    "ticket repro frame",
    "capture edge mirror",
];

/// Realistic cleartext payloads used for `payload "..."` modifiers.
const SAMPLE_PAYLOADS: &[&str] = &[
    "health-check-ok",
    "lab-probe-alpha",
    "sensor-frame-01",
    "diag-echo-test",
    "telemetry-sample",
    "ids-test-marker",
];

/// Realistic hexadecimal payloads used for `hexpayload "..."` modifiers.
const SAMPLE_HEX_PAYLOADS: &[&str] = &[
    "deadbeef",
    "cafebabe0102",
    "465241534d33",
    "0102030405060708",
    "aabbccdd1122",
    "f0e1d2c3b4a5",
];

/// RFC 10024 / FIPS 203 post-quantum and classic TLS 1.3 `keyshare` group names.
const TLS_KEYSHARE_GROUPS: &[&str] = &[
    "x25519",
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "mlkem768",
    "mlkem1024",
];

/// Partition selector enforcing disjoint host, IP, MAC, domain, and MCTP EID pools across splits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitPool {
    /// Training splits across all trainable configurations.
    Train,
    /// Held-out test splits across all configurations except `eval_benchmark`.
    Test,
    /// Held-out `eval_benchmark` test split.
    Eval,
}

impl SplitPool {
    /// Returns the split name label (`"train"` or `"test"`).
    const fn split_name(self) -> &'static str {
        match self {
            Self::Train => "train",
            Self::Test | Self::Eval => "test",
        }
    }

    /// Returns `true` when this pool represents a training split.
    const fn is_train(self) -> bool {
        matches!(self, Self::Train)
    }

    /// Returns the host pair table disjointly assigned to this pool.
    const fn host_pairs(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Train => TRAIN_HOST_PAIRS,
            Self::Test => TEST_HOST_PAIRS,
            Self::Eval => EVAL_HOST_PAIRS,
        }
    }

    /// Returns the domain table disjointly assigned to this pool.
    const fn domains(self) -> &'static [&'static str] {
        match self {
            Self::Train => TRAIN_DOMAINS,
            Self::Test => TEST_DOMAINS,
            Self::Eval => EVAL_DOMAINS,
        }
    }

    /// Returns the disjoint `(dsteid, srceid)` MCTP endpoint ID pair for `sequence`.
    const fn mctp_eids(self, sequence: usize) -> (u8, u8) {
        match self {
            Self::Train => (
                10 + (sequence % 90) as u8,
                100 + ((sequence / 90 + sequence) % 50) as u8,
            ),
            Self::Test => (
                150 + (sequence % 50) as u8,
                200 + ((sequence / 50 + sequence) % 30) as u8,
            ),
            Self::Eval => (
                230 + (sequence % 15) as u8,
                245 + ((sequence / 15 + sequence) % 10) as u8,
            ),
        }
    }

    /// Returns the RFC 5737 documentation IPv4 prefix assigned to this pool.
    const fn doc_ipv4_prefix(self) -> &'static str {
        match self {
            Self::Train => "192.0.2",
            Self::Test => "198.51.100",
            Self::Eval => "203.0.113",
        }
    }
}

/// Deterministic SplitMix64 pseudorandom number generator.
struct DeterministicRng {
    /// Current 64-bit internal generator state.
    state: u64,
}

impl DeterministicRng {
    /// Constructs a new generator initialized with `seed`.
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the state and returns the next 64-bit pseudorandom integer.
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// Returns a uniformly distributed value in `0..upper` (requires `upper > 0`).
    fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    /// Returns an inclusive integer in `low..=high`.
    fn range_u64(&mut self, low: u64, high: u64) -> u64 {
        if high <= low {
            return low;
        }
        low + (self.next_u64() % (high - low + 1))
    }

    /// Selects a deterministic element from a non-empty slice.
    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next_usize(items.len())]
    }

    /// Performs an in-place Fisher-Yates shuffle over `items`.
    fn shuffle<T>(&mut self, items: &mut [T]) {
        if items.len() < 2 {
            return;
        }
        for current in (1..items.len()).rev() {
            let swap_index = self.next_usize(current + 1);
            items.swap(current, swap_index);
        }
    }
}

/// Tracks normalized SHA-256 hashes of training prompts, `.frasm` outputs, and hex inputs to
/// enforce strict zero cross-split train↔test/eval leakage.
#[derive(Default)]
struct LeakageGuard {
    /// Normalized hashes of all prompt/instruction strings in training splits.
    train_prompts: HashSet<[u8; 32]>,
    /// Normalized hashes of all `.frasm` outputs in training splits.
    train_frasm: HashSet<[u8; 32]>,
    /// Normalized hashes of all hex inputs in training splits.
    train_hex: HashSet<[u8; 32]>,
    /// Normalized hashes of all prompt/instruction strings in test/eval splits.
    test_prompts: HashSet<[u8; 32]>,
    /// Normalized hashes of all `.frasm` outputs in test/eval splits.
    test_frasm: HashSet<[u8; 32]>,
    /// Normalized hashes of all hex inputs in test/eval splits.
    test_hex: HashSet<[u8; 32]>,
}

impl LeakageGuard {
    /// Checks whether a candidate `(prompts, frasms, hexes)` collides with the opposite partition.
    fn conflicts(&self, is_train: bool, prompts: &[&str], frasms: &[&str], hexes: &[&str]) -> bool {
        let (opp_p, opp_f, opp_h) = if is_train {
            (&self.test_prompts, &self.test_frasm, &self.test_hex)
        } else {
            (&self.train_prompts, &self.train_frasm, &self.train_hex)
        };
        prompts
            .iter()
            .any(|p| opp_p.contains(&normalized_sha256(p)))
            || frasms.iter().any(|f| opp_f.contains(&normalized_sha256(f)))
            || hexes
                .iter()
                .filter(|h| !h.is_empty())
                .any(|h| opp_h.contains(&normalized_sha256(h)))
    }

    /// Registers `(prompts, frasms, hexes)` into the guard partition for `is_train`.
    fn record(&mut self, is_train: bool, prompts: &[&str], frasms: &[&str], hexes: &[&str]) {
        let (dst_p, dst_f, dst_h) = if is_train {
            (
                &mut self.train_prompts,
                &mut self.train_frasm,
                &mut self.train_hex,
            )
        } else {
            (
                &mut self.test_prompts,
                &mut self.test_frasm,
                &mut self.test_hex,
            )
        };
        for p in prompts {
            dst_p.insert(normalized_sha256(p));
        }
        for f in frasms {
            dst_f.insert(normalized_sha256(f));
        }
        for h in hexes {
            if !h.is_empty() {
                dst_h.insert(normalized_sha256(h));
            }
        }
    }

    /// Asserts zero intersection between train and test/eval partitions across all three sets.
    fn assert_disjoint(&self) {
        let p_overlap = self.train_prompts.intersection(&self.test_prompts).count();
        let f_overlap = self.train_frasm.intersection(&self.test_frasm).count();
        let h_overlap = self.train_hex.intersection(&self.test_hex).count();
        assert_eq!(
            p_overlap, 0,
            "cross-split prompt leakage detected ({p_overlap})"
        );
        assert_eq!(
            f_overlap, 0,
            "cross-split .frasm leakage detected ({f_overlap})"
        );
        assert_eq!(
            h_overlap, 0,
            "cross-split hex leakage detected ({h_overlap})"
        );
    }
}

/// Byte count, SHA-256 hex digest, and example count for a single emitted JSONL split.
#[derive(Debug, Clone)]
struct SplitMetrics {
    /// Logical dataset configuration name (e.g., `text_to_frasm`).
    config_name: String,
    /// Split name (`train` or `test`).
    split_name: String,
    /// Path relative to `datasets/` (forward slashes).
    relative_path: String,
    /// Total JSONL records written to this split.
    num_examples: usize,
    /// Exact file size in bytes on disk.
    num_bytes: u64,
    /// Lowercase 64-character hexadecimal SHA-256 digest of the file.
    sha256: String,
}

/// Verified compilation artifacts produced for a valid `.frasm` program.
struct CompiledArtifact {
    /// Sorted unique lowercase protocol keywords emitted by the program.
    protocols: Vec<String>,
    /// OSI layer classification (`L2`, `L3`, `L4`, `L7`, or `multi`).
    osi_layer: String,
    /// Number of synthesized frames.
    packet_count: usize,
    /// Total wire bytes across all frames.
    wire_bytes: usize,
    /// Relative-timestamp packet ladder formatted with per-frame linktypes.
    packet_ladder: String,
    /// Lowercase hex encoding of the first frame capped at `512` hex characters.
    first_frame_hex: String,
}

/// A single ChatML conversational turn (`role` and `content`) for TRL / Unsloth / Axolotl trainers.
#[derive(Debug, Clone)]
struct ChatMessage {
    /// Conversational speaker role (`"system"`, `"user"`, or `"assistant"`).
    role: &'static str,
    /// Message text payload.
    content: String,
}

/// A single generated `text_to_frasm` record.
struct TextToFrasmRecord {
    /// Unique identifier for the record.
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Natural-language practitioner instruction prompt.
    instruction: String,
    /// Compiler-verified `.frasm` source code.
    frasm: String,
    /// Compiled metadata and packet ladder artifacts.
    artifact: CompiledArtifact,
    /// Native 3-turn ChatML conversation (`system`, `user`, `assistant`).
    messages: Vec<ChatMessage>,
}

/// A single generated `pcap_decompile_and_redact` record.
struct DecompileRecord {
    /// Unique identifier for the record.
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Natural-language instruction asking for decompilation and redaction.
    instruction: String,
    /// Lowercase hex encoding of the first frame capped at `512` hex characters.
    first_frame_hex: String,
    /// Number of frames contained in the synthetic PCAPNG capture.
    packet_count: usize,
    /// Relative-timestamp packet ladder formatted with per-frame linktypes.
    packet_ladder: String,
    /// Canonical `.frasm` source emitted by `reverse_pcap_bytes`.
    reversed_frasm: String,
    /// Exact confidential inventory counts scanned from `reversed_frasm`.
    confidential_counts: ConfidentialInventory,
    /// Sanitized `.frasm` output verified with `parse_program`.
    redacted_frasm: String,
    /// Sorted unique lowercase protocol keywords present in the synthetic capture.
    protocols: Vec<String>,
    /// Native 3-turn ChatML conversation (`system`, `user`, `assistant`).
    messages: Vec<ChatMessage>,
}

/// A single generated `compiler_dpo_repair` preference pair record.
struct DpoRepairRecord {
    /// Unique identifier for the record.
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Repair prompt presenting the failing `.frasm` snippet and compiler diagnostic.
    prompt: String,
    /// Valid, compiler-verified `.frasm` repair.
    chosen: String,
    /// Genuinely failing `.frasm` snippet.
    rejected: String,
    /// Named error class bucket describing the defect.
    error_category: String,
    /// Display error message emitted by the FrameAssembly compiler.
    compiler_error: String,
    /// Non-empty remediation hint emitted by `miette::Diagnostic::help()`.
    compiler_help: String,
    /// Sorted unique lowercase protocol keywords represented in `chosen`.
    protocols: Vec<String>,
}

/// A single generated `frasm_edit_and_refactor` record.
struct EditRefactorRecord {
    /// Unique identifier for the record.
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Edit category label (e.g., `vlan_encap`, `flow_copies_refactor`).
    edit_type: String,
    /// Edit instruction describing the requested transformation.
    instruction: String,
    /// Valid, compiler-verified baseline `.frasm` program.
    baseline_frasm: String,
    /// Valid, compiler-verified edited target `.frasm` program.
    target_frasm: String,
    /// Sorted unique lowercase protocol keywords in `target_frasm`.
    protocols: Vec<String>,
    /// Number of wire frames emitted by `baseline_frasm`.
    baseline_packet_count: usize,
    /// Number of wire frames emitted by `target_frasm`.
    target_packet_count: usize,
    /// Signed frame delta (`target_packet_count - baseline_packet_count`).
    packet_delta: i64,
    /// Total wire bytes emitted by `baseline_frasm`.
    baseline_wire_bytes: usize,
    /// Total wire bytes emitted by `target_frasm`.
    target_wire_bytes: usize,
    /// Signed byte delta (`target_wire_bytes - baseline_wire_bytes`).
    wire_byte_delta: i64,
    /// Native 3-turn ChatML conversation (`system`, `user`, `assistant`).
    messages: Vec<ChatMessage>,
}

/// A single generated `wire_hex_to_frasm_and_summary` record.
struct WireHexRecord {
    /// Unique identifier for the record.
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Prompt requesting decoding from raw wire hex into `.frasm` and summary JSON.
    instruction: String,
    /// Standard libpcap/PCAPNG linktype (`1` Ethernet, `276` `LINUX_SLL2`).
    linktype: u32,
    /// Full wire frame length in bytes before any hex truncation.
    wire_bytes: usize,
    /// Whether `frame_hex` was capped at `MAX_WIRE_FRAME_HEX_CHARS`.
    frame_hex_truncated: bool,
    /// Bounded lowercase hexadecimal encoding of the wire frame.
    frame_hex: String,
    /// Canonical `.frasm` emitted by `reverse_pcap_bytes`.
    decompiled_frasm: String,
    /// Structured frame inspection summary from `inspect_frame_with_linktype`.
    frame_summary: FrameSummary,
    /// Sorted unique lowercase protocol keywords present in the frame.
    protocols: Vec<String>,
    /// Native 3-turn ChatML conversation (`system`, `user`, `assistant`).
    messages: Vec<ChatMessage>,
}

/// A single generated `rlvr_verifiable_tasks` record for TRL `GRPOTrainer` and conversational `SFTTrainer`.
struct RlvrTaskRecord {
    /// Unique RLVR task identifier (`rlvr_train_00001` / `rlvr_test_00001`).
    id: String,
    /// Split name (`train` or `test`).
    split: String,
    /// Functional RLVR task family bucket.
    task_family: String,
    /// Difficulty rating (`easy`, `medium`, or `hard`).
    difficulty: String,
    /// 2-turn ChatML prompt (`system`, `user`) stating all verifiable constraints explicitly.
    prompt: Vec<ChatMessage>,
    /// 1-turn ChatML reference completion (`assistant`) wrapping `.frasm` in a fenced code block.
    completion: Vec<ChatMessage>,
    /// Sorted unique lowercase protocol keywords expected in a valid solution.
    expected_protocols: Vec<String>,
    /// Specific lowercase modifier/wrapper/structural keywords required in the `.frasm` solution.
    required_modifiers: Vec<String>,
    /// Sorted unique PCAPNG linktypes emitted by the compiled frames (`1` and/or `276`).
    expected_linktypes: Vec<u16>,
    /// Exact number of wire frames required upon compilation.
    exact_packet_count: usize,
    /// Minimum total wire byte count required across compiled frames.
    min_wire_bytes: usize,
    /// Compiler-verified reference `.frasm` solution.
    reference_frasm: String,
    /// Lowercase hex encoding of the first compiled frame capped at `512` hex characters.
    reference_first_frame_hex: String,
}

/// A single held-out `eval_benchmark` record.
struct EvalBenchmarkRecord {
    /// Unique benchmark task identifier.
    id: String,
    /// Task family matching one of the five trainable configurations.
    task_family: String,
    /// Functional evaluation category.
    category: String,
    /// Difficulty rating (`easy`, `medium`, or `hard`).
    difficulty: String,
    /// Held-out practitioner evaluation prompt.
    prompt: String,
    /// Sorted unique lowercase protocol keywords expected in a valid solution.
    expected_protocols: Vec<String>,
    /// Minimum number of frames expected when compiled.
    min_packets: usize,
    /// Verified canonical reference `.frasm` solution.
    reference_frasm: String,
    /// Reference packet ladder generated from `reference_frasm`.
    reference_packet_ladder: String,
}

/// Cumulative category bucket counts observed across `pcap_decompile_and_redact`.
#[derive(Default)]
struct RedactionBucketTotals {
    /// Bucket 1 count.
    bucket_a_total: usize,
    /// Bucket 2 count.
    bucket_b_total: usize,
    /// Bucket 3 count.
    bucket_c_total: usize,
    /// Bucket 4 count.
    bucket_d_total: usize,
    /// Bucket 5 count.
    bucket_e_total: usize,
}

impl RedactionBucketTotals {
    /// Adds one record's inventory counters into the running bucket totals.
    fn add(&mut self, inventory: &ConfidentialInventory) {
        self.bucket_a_total += inventory.ip_count;
        self.bucket_b_total += inventory.mac_and_l2_count;
        self.bucket_c_total += inventory.names_and_ids_count;
        self.bucket_d_total += inventory.credentials_count;
        self.bucket_e_total += inventory.payloads_and_bodies_count;
    }
}

/// Returns a deterministic SHA-256 digest of whitespace-collapsed lowercase `text`.
fn normalized_sha256(text: &str) -> [u8; 32] {
    let mut normalized = String::with_capacity(text.len());
    for (idx, word) in text.split_whitespace().enumerate() {
        if idx > 0 {
            normalized.push(' ');
        }
        for ch in word.chars() {
            for lower in ch.to_lowercase() {
                normalized.push(lower);
            }
        }
    }
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Writes an RFC 8259 escaped JSON string literal (including surrounding double quotes).
fn push_json_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0C}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                let _ = write!(output, "\\u{:04x}", control as u32);
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

/// Serializes a string slice as a compact JSON array of escaped strings.
fn push_json_string_array(output: &mut String, items: &[String]) {
    output.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        push_json_string(output, item);
    }
    output.push(']');
}

/// Serializes a `u16` slice as a compact JSON array of integers.
fn push_json_u16_array(output: &mut String, items: &[u16]) {
    output.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let _ = write!(output, "{item}");
    }
    output.push(']');
}

/// Serializes a slice of [`ChatMessage`] items as a compact ChatML JSON array.
fn push_json_chat_messages(output: &mut String, messages: &[ChatMessage]) {
    output.push('[');
    for (index, message) in messages.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str("{\"role\":");
        push_json_string(output, message.role);
        output.push_str(",\"content\":");
        push_json_string(output, &message.content);
        output.push('}');
    }
    output.push(']');
}

/// Constructs a canonical 3-turn (`system`, `user`, `assistant`) ChatML message vector.
fn build_sft_chat_messages(
    system_prompt: &'static str,
    user_content: String,
    assistant_content: String,
) -> Vec<ChatMessage> {
    vec![
        ChatMessage {
            role: "system",
            content: system_prompt.to_string(),
        },
        ChatMessage {
            role: "user",
            content: user_content,
        },
        ChatMessage {
            role: "assistant",
            content: assistant_content,
        },
    ]
}

/// Constructs a 5-turn (`system`, `user`, `assistant`, `user`, `assistant`) multi-turn ChatML message vector.
fn build_sft_multiturn_chat_messages(
    system_prompt: &'static str,
    user_1: String,
    assistant_1: String,
    user_2: String,
    assistant_2: String,
) -> Vec<ChatMessage> {
    vec![
        ChatMessage {
            role: "system",
            content: system_prompt.to_string(),
        },
        ChatMessage {
            role: "user",
            content: user_1,
        },
        ChatMessage {
            role: "assistant",
            content: assistant_1,
        },
        ChatMessage {
            role: "user",
            content: user_2,
        },
        ChatMessage {
            role: "assistant",
            content: assistant_2,
        },
    ]
}

/// Serializes a boolean slice as a compact JSON array of `true`/`false` literals.
fn push_json_bool_array(output: &mut String, items: &[bool]) {
    output.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(if *item { "true" } else { "false" });
    }
    output.push(']');
}

/// Typed syntax and placeholder metadata for a protocol-scoped modifier parsed from `llms-full.txt` Section 2.
#[derive(Debug, Clone)]
struct ModifierSchema {
    /// Strict-lowercase `[a-z0-9]+` modifier keyword.
    name: String,
    /// Number of argument placeholders accepted by this modifier (`0` for bare flags).
    arity: usize,
    /// Canonical syntax snippet inside `[...]` (for example, `header <name> <val>`).
    syntax: String,
    /// Argument placeholder tokens stripped of outer double quotes (for example, `["<name>", "<val>"]`).
    placeholders: Vec<String>,
    /// Whether each corresponding placeholder in `placeholders` was enclosed in double quotes `"..."`.
    is_quoted: Vec<bool>,
}

/// Parsed `llms-full.txt` Section 2 specification, defaults, and typed modifier schemas for a single protocol.
#[derive(Debug, Clone)]
struct ProtocolSchema {
    /// Section 2 domain category title (for example, `"L2 Switching, Core & Fallbacks"`).
    category: String,
    /// Parenthetical wire/RFC specification summary from the Section 2 protocol heading.
    spec_summary: String,
    /// Documented default field values and wire behavior (`- Defaults: ...`).
    defaults: String,
    /// Ordered list of protocol-scoped modifier schemas parsed from `[...]` syntax groups.
    modifiers: Vec<ModifierSchema>,
}

/// Returns the stable variant name string for a [`TransportClass`].
const fn transport_class_name(transport: TransportClass) -> &'static str {
    match transport {
        TransportClass::L2MacOnly => "L2MacOnly",
        TransportClass::L2OptionalUdp => "L2OptionalUdp",
        TransportClass::L3Raw => "L3Raw",
        TransportClass::L3Udp => "L3Udp",
        TransportClass::L3UdpOptional => "L3UdpOptional",
        TransportClass::L3Tcp => "L3Tcp",
        TransportClass::L3DualTcpUdp => "L3DualTcpUdp",
        TransportClass::L4Native => "L4Native",
        TransportClass::L7Tcp => "L7Tcp",
        TransportClass::L7Udp => "L7Udp",
        TransportClass::L7Sctp => "L7Sctp",
        TransportClass::L7DualTcpUdp => "L7DualTcpUdp",
    }
}

/// Returns all `transport <proto>` override carrier names accepted by `meta`.
fn supported_transport_names(meta: &ProtocolMeta) -> Vec<String> {
    let mut out = Vec::new();
    for (variant, name) in [
        (TransportProto::Tcp, "tcp"),
        (TransportProto::Udp, "udp"),
        (TransportProto::Sctp, "sctp"),
        (TransportProto::Dccp, "dccp"),
        (TransportProto::Udplite, "udplite"),
    ] {
        if meta.supports_transport(variant) {
            out.push(name.to_string());
        }
    }
    out
}

/// Splits a Section 2 `[...]` bracket group on top-level `'|'` characters outside `<...>` and `"..."`.
fn split_top_level_pipes(group: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut angle_depth = 0usize;
    let mut in_quotes = false;
    let mut segment_start = 0usize;
    for (idx, ch) in group.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '<' if !in_quotes => angle_depth = angle_depth.saturating_add(1),
            '>' if !in_quotes => angle_depth = angle_depth.saturating_sub(1),
            '|' if !in_quotes && angle_depth == 0 => {
                parts.push(group[segment_start..idx].trim());
                segment_start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(group[segment_start..].trim());
    parts
}

/// Tokenizes a single modifier branch into `[modifier_name, placeholder_1, ...]`, preserving `"<...>"` and `<...>`.
fn tokenize_modifier_branch(branch: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut angle_depth = 0usize;
    let mut in_quotes = false;
    for ch in branch.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            '<' if !in_quotes => {
                angle_depth = angle_depth.saturating_add(1);
                current.push(ch);
            }
            '>' if !in_quotes => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(ch);
            }
            ws if ws.is_whitespace() && !in_quotes && angle_depth == 0 => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Parses one Section 2 `[...]` bracket group into zero or more [`ModifierSchema`] entries.
fn parse_modifier_group(
    raw_group: &str,
    seen_names: &mut BTreeSet<String>,
    out: &mut Vec<ModifierSchema>,
) {
    let trimmed = raw_group.trim();
    if trimmed.is_empty() || trimmed.starts_with("transport ") {
        return;
    }
    let branches = split_top_level_pipes(trimmed);
    let parsed_branches: Vec<Vec<String>> = branches
        .into_iter()
        .map(tokenize_modifier_branch)
        .filter(|tokens| !tokens.is_empty())
        .collect();
    if parsed_branches.is_empty() {
        return;
    }

    let shared_tail: Option<&[String]> = if parsed_branches.len() > 1
        && parsed_branches
            .iter()
            .take(parsed_branches.len() - 1)
            .all(|b| b.len() == 1)
        && parsed_branches.last().is_some_and(|last| last.len() > 1)
    {
        parsed_branches.last().map(|last| &last[1..])
    } else {
        None
    };

    for branch_tokens in &parsed_branches {
        let head = branch_tokens[0].trim_end_matches('.');
        if head.is_empty()
            || head.starts_with('<')
            || head.starts_with('"')
            || !head
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        {
            continue;
        }
        if !seen_names.insert(head.to_string()) {
            continue;
        }
        let raw_args: &[String] = if let Some(shared) = shared_tail {
            shared
        } else {
            &branch_tokens[1..]
        };
        let mut placeholders = Vec::with_capacity(raw_args.len());
        let mut is_quoted = Vec::with_capacity(raw_args.len());
        for raw_arg in raw_args {
            if raw_arg.starts_with('"') && raw_arg.ends_with('"') && raw_arg.len() >= 2 {
                is_quoted.push(true);
                placeholders.push(raw_arg[1..raw_arg.len() - 1].to_string());
            } else {
                is_quoted.push(false);
                placeholders.push(raw_arg.clone());
            }
        }
        let syntax = if raw_args.is_empty() {
            head.to_string()
        } else {
            format!("{head} {}", raw_args.join(" "))
        };
        out.push(ModifierSchema {
            name: head.to_string(),
            arity: placeholders.len(),
            syntax,
            placeholders,
            is_quoted,
        });
    }
}

/// Parses `llms-full.txt` Section 2 into a verified `1,175`-entry [`ProtocolSchema`] catalog.
fn load_protocol_schemas(repo_root: &Path) -> BTreeMap<&'static str, ProtocolSchema> {
    let llms_path = repo_root.join("llms-full.txt");
    let raw = fs::read_to_string(&llms_path)
        .unwrap_or_else(|error| panic!("read llms-full.txt for Section 2 schemas: {error}"));
    let section_2 = raw
        .split_once("\n## 2.")
        .and_then(|(_, rest)| rest.split_once("\n## 3."))
        .map(|(body, _)| body)
        .unwrap_or_else(|| panic!("llms-full.txt must contain '## 2.' and '## 3.' headings"));

    let meta_by_kw: BTreeMap<&'static str, &'static ProtocolMeta> = ALL_PROTOCOLS
        .iter()
        .map(|meta| (meta.keyword, meta))
        .collect();

    let lines: Vec<&str> = section_2.lines().collect();
    let mut current_category = "Uncategorized".to_string();
    let mut schemas = BTreeMap::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(after_hashes) = trimmed.strip_prefix("### ") {
            let after_num = after_hashes
                .split_once(' ')
                .map_or(after_hashes, |(_, title)| title)
                .trim();
            let clean_cat = after_num
                .rsplit_once(" (`")
                .map_or(after_num, |(title, _)| title)
                .trim();
            if !clean_cat.is_empty() {
                current_category = clean_cat.to_string();
            }
            continue;
        }
        if !trimmed.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Some((_, after_num)) = trimmed.split_once(". **`") else {
            continue;
        };
        let Some((raw_kw, after_bold)) = after_num.split_once("`**") else {
            continue;
        };
        let Some(&meta) = meta_by_kw.get(raw_kw) else {
            panic!("unknown protocol keyword '{raw_kw}' in llms-full.txt Section 2");
        };
        let marker = format!(": `{raw_kw}");
        let Some((spec_raw, after_proto)) = after_bold.rsplit_once(&marker) else {
            panic!(
                "missing syntax template for '{}' in llms-full.txt Section 2",
                meta.keyword
            );
        };
        let spec_trimmed = spec_raw.trim();
        let spec_unwrapped = spec_trimmed
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(spec_trimmed)
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        let spec_summary = if spec_unwrapped.trim().is_empty() {
            format!("{} protocol", meta.layer.as_str())
        } else {
            spec_unwrapped.trim().to_string()
        };

        let Some((template_tail, _)) = after_proto.split_once('`') else {
            panic!(
                "unclosed syntax backtick for '{}' in llms-full.txt Section 2",
                meta.keyword
            );
        };

        let mut modifiers = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut scan = template_tail;
        while let Some((_, after_open)) = scan.split_once('[') {
            let Some((raw_group, rest)) = after_open.split_once(']') else {
                panic!(
                    "unclosed '[' in '{}' Section 2 syntax template",
                    meta.keyword
                );
            };
            scan = rest;
            parse_modifier_group(raw_group, &mut seen_names, &mut modifiers);
        }

        let mut defaults = String::new();
        let mut lookahead = idx + 1;
        while lookahead < lines.len() {
            let next_trimmed = lines[lookahead].trim();
            if next_trimmed.is_empty() {
                lookahead += 1;
                continue;
            }
            if let Some(rest) = next_trimmed.strip_prefix("- Defaults:") {
                defaults = rest.trim().to_string();
            } else if let Some(rest) = next_trimmed.strip_prefix("- ") {
                defaults = rest.trim().to_string();
            }
            break;
        }
        if defaults.is_empty() {
            defaults = format!(
                "Zero mandatory modifiers; standard {} `{}` wire defaults.",
                meta.layer.as_str(),
                meta.keyword
            );
        }

        let prev = schemas.insert(
            meta.keyword,
            ProtocolSchema {
                category: current_category.clone(),
                spec_summary,
                defaults,
                modifiers,
            },
        );
        assert!(
            prev.is_none(),
            "duplicate Section 2 entry for '{}'",
            meta.keyword
        );
    }

    assert_eq!(
        schemas.len(),
        ALL_PROTOCOLS.len(),
        "llms-full.txt Section 2 schema count mismatch"
    );
    for meta in ALL_PROTOCOLS {
        assert!(
            schemas.contains_key(meta.keyword),
            "llms-full.txt Section 2 missing protocol '{}'",
            meta.keyword
        );
    }
    schemas
}

/// Static schema entry describing one of the `15` v4.0.0 flow parameter datatypes.
struct DatatypeMeta {
    /// Canonical lowercase `.frasm` datatype name.
    name: &'static str,
    /// Whether `random` is accepted as a call-site argument for this type.
    allows_random: bool,
    /// Whether `a..b` ranges are accepted as a call-site argument for this type.
    allows_range: bool,
    /// Concise summary of accepted values and wire behavior.
    summary: &'static str,
}

/// All `15` v4.0.0 flow parameter datatypes emitted into `datasets/protocols.json`.
const DATATYPE_METADATA: &[DatatypeMeta] = &[
    DatatypeMeta {
        name: "host",
        allows_random: false,
        allows_range: false,
        summary: "Declared host identifier with IP, MAC, and L4 connection state.",
    },
    DatatypeMeta {
        name: "protocol",
        allows_random: false,
        allows_range: false,
        summary: "Any of the 1,175 built-in protocol keywords for frame or transport slots.",
    },
    DatatypeMeta {
        name: "ip",
        allows_random: true,
        allows_range: true,
        summary: "IPv4 or IPv6 literal, host reference (extracts IP), or same-family range.",
    },
    DatatypeMeta {
        name: "ipv4",
        allows_random: true,
        allows_range: true,
        summary: "IPv4 literal, IPv4 host reference, random pool host, or IPv4 range.",
    },
    DatatypeMeta {
        name: "ipv6",
        allows_random: true,
        allows_range: true,
        summary: "IPv6 literal, IPv6 host reference, random pool host, or IPv6 range.",
    },
    DatatypeMeta {
        name: "cidr",
        allows_random: false,
        allows_range: false,
        summary: "Unquoted <ip>/<len> prefix with zero host bits.",
    },
    DatatypeMeta {
        name: "netmask",
        allows_random: false,
        allows_range: false,
        summary: "Contiguous dotted IPv4 subnet mask such as 255.255.255.0.",
    },
    DatatypeMeta {
        name: "mac",
        allows_random: true,
        allows_range: false,
        summary: "Colon, hyphen, or Cisco dot-quad Ethernet MAC address (random uses 02:xx:...).",
    },
    DatatypeMeta {
        name: "port",
        allows_random: true,
        allows_range: true,
        summary: "TCP/UDP/SCTP port number in 0..=65535 (random uses 49152..=65535 src / 1..=65535 dst).",
    },
    DatatypeMeta {
        name: "vlan",
        allows_random: true,
        allows_range: true,
        summary: "IEEE 802.1Q VLAN ID in 0..=4095 (random uses 1..=4094).",
    },
    DatatypeMeta {
        name: "duration",
        allows_random: true,
        allows_range: false,
        summary: "Inter-frame wait duration <u64><ns|us|ms|s|m|h|d> (renamed from time).",
    },
    DatatypeMeta {
        name: "int",
        allows_random: true,
        allows_range: true,
        summary: "Full-width decimal or 0x hexadecimal integer value or range.",
    },
    DatatypeMeta {
        name: "string",
        allows_random: true,
        allows_range: false,
        summary: "Double-quoted text string literal (renamed from text).",
    },
    DatatypeMeta {
        name: "hex",
        allows_random: true,
        allows_range: false,
        summary: "Bare double-quoted hex bytes, hex \"...\", or 0x literal.",
    },
    DatatypeMeta {
        name: "oid",
        allows_random: false,
        allows_range: false,
        summary: "Dotted SNMP object identifier such as 1.3.6.1.2.1.1.1.0.",
    },
];

/// Serializes the `1,175`-protocol, `16`-prelude-flow, and `15`-datatype catalog as `datasets/protocols.json`.
fn build_protocols_json(schemas: &BTreeMap<&'static str, ProtocolSchema>) -> String {
    let mut out = String::with_capacity(ALL_PROTOCOLS.len() * 1_450);
    out.push_str("{\n  \"schema_version\": \"1.1\",\n  \"frameassembly_version\": ");
    push_json_string(&mut out, env!("CARGO_PKG_VERSION"));
    out.push_str(",\n  \"release_date\": ");
    push_json_string(&mut out, RELEASE_DATE);
    let _ = writeln!(
        out,
        ",\n  \"prelude_flow_count\": {},\n  \"prelude_flows\": [",
        PRELUDE_FLOW_METADATA.len()
    );
    for (idx, flow) in PRELUDE_FLOW_METADATA.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("    {\n      \"name\": ");
        push_json_string(&mut out, flow.name);
        out.push_str(",\n      \"module\": ");
        push_json_string(&mut out, flow.module);
        out.push_str(",\n      \"signature\": ");
        push_json_string(&mut out, flow.signature);
        out.push_str(",\n      \"params\": [");
        for (p_idx, (param_name, param_type)) in flow.params.iter().enumerate() {
            if p_idx > 0 {
                out.push_str(", ");
            }
            out.push_str("{\"name\": ");
            push_json_string(&mut out, param_name);
            out.push_str(", \"type\": ");
            push_json_string(&mut out, param_type);
            out.push('}');
        }
        let _ = write!(
            out,
            "],\n      \"emitted_packets\": {}",
            flow.emitted_packets
        );
        out.push_str(",\n      \"summary\": ");
        push_json_string(&mut out, flow.summary);
        out.push_str("\n    }");
    }
    let _ = writeln!(
        out,
        "\n  ],\n  \"datatype_count\": {},\n  \"datatypes\": [",
        DATATYPE_METADATA.len()
    );
    for (idx, dt) in DATATYPE_METADATA.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("    {\n      \"name\": ");
        push_json_string(&mut out, dt.name);
        let _ = write!(
            out,
            ",\n      \"allows_random\": {},\n      \"allows_range\": {},\n      \"summary\": ",
            dt.allows_random, dt.allows_range
        );
        push_json_string(&mut out, dt.summary);
        out.push_str("\n    }");
    }
    let _ = writeln!(
        out,
        "\n  ],\n  \"protocol_count\": {},\n  \"protocols\": [",
        ALL_PROTOCOLS.len()
    );

    for (idx, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let schema = schemas
            .get(meta.keyword)
            .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("    {\n      \"keyword\": ");
        push_json_string(&mut out, meta.keyword);
        out.push_str(",\n      \"osi_layer\": ");
        push_json_string(&mut out, meta.layer.as_str());
        out.push_str(",\n      \"category\": ");
        push_json_string(&mut out, &schema.category);
        out.push_str(",\n      \"spec_summary\": ");
        push_json_string(&mut out, &schema.spec_summary);
        out.push_str(",\n      \"transport_class\": ");
        push_json_string(&mut out, transport_class_name(meta.transport));
        let _ = write!(
            out,
            ",\n      \"default_tcp\": {},\n      \"default_port\": ",
            meta.default_tcp
        );
        match meta.default_port {
            Some(port) => {
                let _ = write!(out, "{port}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\n      \"requires_ip\": {},\n      \"ipv6_only\": {},\n      \"mctp_linux_sll2\": {}",
            meta.requires_ip(),
            meta.is_ipv6_only(),
            is_mctp_protocol(meta.protocol)
        );
        out.push_str(",\n      \"supported_transports\": ");
        let transports = supported_transport_names(meta);
        push_json_string_array(&mut out, &transports);
        out.push_str(",\n      \"defaults\": ");
        push_json_string(&mut out, &schema.defaults);
        out.push_str(",\n      \"modifiers\": [");
        for (m_idx, m_schema) in schema.modifiers.iter().enumerate() {
            if m_idx > 0 {
                out.push(',');
            }
            out.push_str("\n        {\"name\": ");
            push_json_string(&mut out, &m_schema.name);
            let _ = write!(out, ", \"arity\": {}, \"syntax\": ", m_schema.arity);
            push_json_string(&mut out, &m_schema.syntax);
            out.push_str(", \"placeholders\": ");
            push_json_string_array(&mut out, &m_schema.placeholders);
            out.push_str(", \"is_quoted\": ");
            push_json_bool_array(&mut out, &m_schema.is_quoted);
            out.push('}');
        }
        if !schema.modifiers.is_empty() {
            out.push_str("\n      ");
        }
        out.push_str("]\n    }");
    }
    out.push_str("\n  ]\n}\n");
    out
}

/// Returns `true` if `addr` belongs to an approved private, loopback, multicast, or RFC 5737 range.
const fn is_allowed_ipv4(addr: Ipv4Addr) -> bool {
    let octets = addr.octets();
    octets[0] == 10
        || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] == 127
        || octets[0] == 0
        || (octets[0] >= 224 && octets[0] <= 239)
        || (octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255)
}

/// Returns `true` if `addr` belongs to an approved documentation (`2001:db8::/32`), ULA, link-local, or multicast range.
const fn is_allowed_ipv6(addr: Ipv6Addr) -> bool {
    let segs = addr.segments();
    (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || ((segs[0] & 0xfe00) == 0xfc00)
        || ((segs[0] & 0xffc0) == 0xfe80)
        || addr.is_loopback()
        || addr.is_unspecified()
        || ((segs[0] & 0xff00) == 0xff00)
}

/// Verifies that every IPv4 and IPv6 literal following an IP-context keyword in `frasm_text` belongs to approved ranges.
fn frasm_has_only_allowed_ips(frasm_text: &str) -> bool {
    /// IPv4-bearing modifier and host-attribute keywords audited for allowed ranges.
    const V4_CTX: &[&str] = &[
        "ip",
        "ipv4",
        "rdata",
        "prefix",
        "nexthop",
        "nlri",
        "withdraw",
        "nasip",
        "framedip",
        "routerid",
        "areaid",
        "bgpid",
        "vip",
        "agentip",
        "ciaddr",
        "yiaddr",
        "siaddr",
        "router",
        "dnsserver",
        "gateway",
        "group",
        "spa",
        "senderip",
        "tpa",
        "targetip",
        "clientip",
        "serverip",
        "addr",
        "rasaddr",
    ];
    /// IPv6-bearing modifier and host-attribute keywords audited for allowed ranges.
    const V6_CTX: &[&str] = &[
        "ip",
        "ipv6",
        "rdata",
        "prefix",
        "nexthop",
        "nlri",
        "withdraw",
        "target",
        "multicastaddr",
        "addr",
        "rasaddr",
        "gateway",
    ];

    let tokens: Vec<&str> = frasm_text.split_whitespace().collect();
    for idx in 0..tokens.len().saturating_sub(1) {
        let kw = tokens[idx].trim_matches(|ch: char| !ch.is_ascii_alphanumeric());
        let first_clean = tokens[idx + 1]
            .trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | '}' | '{'));
        let candidate = if first_clean == "random" && idx + 2 < tokens.len() {
            tokens[idx + 2]
                .trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | '}' | '{'))
        } else {
            first_clean
        };
        let raw_val = candidate.split('/').next().unwrap_or("");
        if V4_CTX.contains(&kw)
            && raw_val.bytes().filter(|&b| b == b'.').count() == 3
            && raw_val.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && let Ok(v4) = Ipv4Addr::from_str(raw_val)
            && !is_allowed_ipv4(v4)
        {
            return false;
        }
        if V6_CTX.contains(&kw)
            && raw_val.contains(':')
            && let Ok(v6) = Ipv6Addr::from_str(raw_val)
            && !is_allowed_ipv6(v6)
        {
            return false;
        }
    }
    true
}

/// Compiled frames, host IP mappings, and emitted protocols produced by [`try_compile`].
type TryCompileOutput = (
    Vec<CompiledFrame>,
    Vec<(String, core::net::IpAddr)>,
    Vec<Protocol>,
);

/// Deterministic compile options used across offline dataset generation.
const DATASET_COMPILE_OPTIONS: CompileOptions = CompileOptions {
    seed_override: Some(42),
    limits: CompileLimits::WASM,
};

/// Non-panicking full-pipeline check (`load_virtual_project` + `compile_program_with_options`).
fn try_compile(frasm_source: &str) -> Option<TryCompileOutput> {
    let empty = BTreeMap::new();
    let project = load_virtual_project(
        "dataset.frasm",
        frasm_source,
        &empty,
        false,
        CompileLimits::WASM,
    )
    .ok()?;
    project
        .with_program(|program| {
            let (compiled_frames, host_mappings) =
                compile_program_with_options(program, DATASET_COMPILE_OPTIONS).ok()?;
            if compiled_frames.is_empty() {
                return None;
            }
            Some((compiled_frames, host_mappings, program.emitted_protocols()))
        })
        .ok()?
}

/// Extracts all built-in `.frasm` keyword tokens present outside comments and string literals.
fn extract_lexed_keywords(frasm_source: &str) -> BTreeSet<String> {
    let tokens = lex(frasm_source).unwrap_or_else(|error| {
        panic!("generated .frasm failed lex() during keyword extraction: {error:?}")
    });
    let mut out = BTreeSet::new();
    for (token, span) in tokens {
        if token.is_keyword()
            && let Some(slice) = frasm_source.get(span)
        {
            out.insert(slice.to_string());
        }
    }
    out
}

/// Encodes up to `max_hex_chars / 2` bytes from `frame_bytes` as lowercase hex.
fn encode_hex_capped(frame_bytes: &[u8], max_hex_chars: usize) -> (String, bool) {
    let max_bytes = max_hex_chars / 2;
    let truncated = frame_bytes.len() > max_bytes;
    let capped_length = frame_bytes.len().min(max_bytes);
    let mut hex_output = String::with_capacity(capped_length * 2);
    for byte in &frame_bytes[..capped_length] {
        let _ = write!(hex_output, "{byte:02x}");
    }
    (hex_output, truncated)
}

/// Computes the lowercase 64-character SHA-256 hex digest of `bytes`.
fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex_output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex_output, "{byte:02x}");
    }
    hex_output
}

/// Looks up the canonical [`ProtocolMeta`] record for a [`Protocol`] discriminator.
fn protocol_meta(protocol: Protocol) -> &'static ProtocolMeta {
    frameassembly::ast::registry::protocol_meta(protocol)
}

/// Returns `true` when `protocol` is one of the 5 `LINUX_SLL2` MCTP protocols.
const fn is_mctp_protocol(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Mctp | Protocol::Mctpc | Protocol::Pldm | Protocol::Spdm | Protocol::Nvmemi
    )
}

/// Returns `true` when `meta` should be paired with IPv4 endpoints (using registry metadata).
const fn prefers_ipv4_only(meta: &ProtocolMeta) -> bool {
    meta.is_ipv4_only() || matches!(meta.protocol, Protocol::Dvmrp | Protocol::Rgmp)
}

/// Computes the OSI layer label (`L2`, `L3`, `L4`, `L7`, or `multi`) for a set of protocols.
fn classify_osi_layer(protocols: &[Protocol]) -> String {
    let mut layers = BTreeSet::new();
    for protocol in protocols {
        layers.insert(protocol_meta(*protocol).layer.as_str());
    }
    if layers.len() == 1 {
        layers.into_iter().next().unwrap_or("L7").to_string()
    } else {
        "multi".to_string()
    }
}

/// Compiles `frasm_source` via `load_virtual_project` and returns `(compiled_frames, host_mappings, emitted_protocols)`.
fn compile_checked(
    frasm_source: &str,
) -> (
    Vec<CompiledFrame>,
    Vec<(String, core::net::IpAddr)>,
    Vec<Protocol>,
) {
    let empty = BTreeMap::new();
    let project = load_virtual_project(
        "dataset.frasm",
        frasm_source,
        &empty,
        false,
        CompileLimits::WASM,
    )
    .unwrap_or_else(|error| panic!("generated .frasm failed load_virtual_project: {error}"));
    project
        .with_program(|program| {
            let (compiled_frames, host_mappings) =
                compile_program_with_options(program, DATASET_COMPILE_OPTIONS).unwrap_or_else(
                    |error| panic!("generated .frasm failed compile_program_with_options: {error}"),
                );
            assert!(
                !compiled_frames.is_empty(),
                "generated .frasm emitted zero frames"
            );
            (compiled_frames, host_mappings, program.emitted_protocols())
        })
        .unwrap_or_else(|error| panic!("generated .frasm failed parse_and_merge: {error}"))
}

/// Builds a [`CompiledArtifact`] from compiled frames and emitted protocols.
fn artifact_from_frames(
    compiled_frames: &[CompiledFrame],
    emitted_protocols: &[Protocol],
) -> CompiledArtifact {
    let unique_keywords: BTreeSet<String> = emitted_protocols
        .iter()
        .map(|protocol| protocol_meta(*protocol).keyword.to_string())
        .collect();
    let frame_tuples: Vec<(Vec<u8>, u64, u32)> = compiled_frames
        .iter()
        .map(|frame| (frame.data.clone(), frame.timestamp_ns, frame.linktype))
        .collect();
    let wire_bytes = compiled_frames.iter().map(|frame| frame.data.len()).sum();
    let packet_ladder = format_packet_ladder_with_linktypes(&frame_tuples, emitted_protocols);
    let (first_frame_hex, _) =
        encode_hex_capped(&compiled_frames[0].data, MAX_FIRST_FRAME_HEX_CHARS);
    CompiledArtifact {
        protocols: unique_keywords.into_iter().collect(),
        osi_layer: classify_osi_layer(emitted_protocols),
        packet_count: compiled_frames.len(),
        wire_bytes,
        packet_ladder,
        first_frame_hex,
    }
}

/// Parses, semantically validates, and compiles `frasm_source` into a [`CompiledArtifact`].
fn verify_and_compile(frasm_source: &str) -> CompiledArtifact {
    let (compiled_frames, _, emitted_protocols) = compile_checked(frasm_source);
    artifact_from_frames(&compiled_frames, &emitted_protocols)
}

/// Serializes `compiled_frames` + `host_mappings` to multi-IDB PCAPNG using per-frame linktypes.
fn serialize_compiled_pcapng(
    compiled_frames: &[CompiledFrame],
    host_mappings: &[(String, core::net::IpAddr)],
) -> Vec<u8> {
    let pcapng_frames: Vec<(Vec<u8>, u64, Option<String>, u32)> = compiled_frames
        .iter()
        .map(|frame| {
            (
                frame.data.clone(),
                frame.timestamp_ns,
                frame.comment.clone(),
                frame.linktype,
            )
        })
        .collect();
    serialize_pcapng_with_linktypes(&pcapng_frames, host_mappings)
        .unwrap_or_else(|error| panic!("serialize_pcapng_with_linktypes failed: {error}"))
}

/// Returns a deterministic unicast IPv4 pair strictly partitioned by `pool`.
fn next_ipv4_pair(pool: SplitPool, sequence: usize) -> (String, String) {
    let (b_start, b_span, private_b_start) = match pool {
        SplitPool::Train => (1usize, 118usize, 16usize),
        SplitPool::Test => (128usize, 66usize, 23usize),
        SplitPool::Eval => (200usize, 50usize, 28usize),
    };
    let host_a = ((sequence % 120) as u8) + 1;
    let host_b = host_a.saturating_add(120);
    let q1 = sequence / 120;
    let octet3 = ((q1 % 250) as u8) + 1;
    let q2 = q1 / 250;
    let octet2 = (b_start + (q2 % b_span)) as u8;
    let p_span = match pool {
        SplitPool::Train => 7usize,
        SplitPool::Test => 5usize,
        SplitPool::Eval => 4usize,
    };
    let priv2 = (private_b_start + (q2 % p_span)) as u8;
    match (sequence / 17) % 3 {
        0 => (
            format!("10.{octet2}.{octet3}.{host_a}"),
            format!("10.{octet2}.{octet3}.{host_b}"),
        ),
        1 => (
            format!("172.{priv2}.{octet3}.{host_a}"),
            format!("172.{priv2}.{octet3}.{host_b}"),
        ),
        _ => (
            format!("192.168.{octet2}.{host_a}"),
            format!("192.168.{octet2}.{host_b}"),
        ),
    }
}

/// Returns a deterministic unicast IPv6 pair strictly partitioned by `pool`.
fn next_ipv6_pair(pool: SplitPool, sequence: usize) -> (String, String) {
    let seg_base = match pool {
        SplitPool::Train => 0x0001usize,
        SplitPool::Test => 0x4001usize,
        SplitPool::Eval => 0x8001usize,
    };
    let segment = seg_base + ((sequence / 900) % 0x3F00);
    let suffix_a = (sequence % 900) + 10;
    let suffix_b = suffix_a + 1000;
    if (sequence / 13).is_multiple_of(2) {
        (
            format!("2001:db8:{segment:x}::{suffix_a:x}"),
            format!("2001:db8:{segment:x}::{suffix_b:x}"),
        )
    } else {
        (
            format!("fd00:{segment:x}::{suffix_a:x}"),
            format!("fd00:{segment:x}::{suffix_b:x}"),
        )
    }
}

/// Returns a deterministic vendor-OUI unicast MAC pair strictly partitioned by `pool` (octet 4).
fn next_mac_pair(pool: SplitPool, sequence: usize) -> (String, String) {
    let (o4_start, o4_span) = match pool {
        SplitPool::Train => (0x00usize, 0x80usize),
        SplitPool::Test => (0x80usize, 0x40usize),
        SplitPool::Eval => (0xC0usize, 0x40usize),
    };
    let oui_a = VENDOR_MAC_OUIS[sequence % VENDOR_MAC_OUIS.len()];
    let oui_b = VENDOR_MAC_OUIS[(sequence + 3) % VENDOR_MAC_OUIS.len()];
    let octet5 = (sequence & 0xFF) as u8;
    let q1 = sequence / 256;
    let octet4 = (o4_start + (q1 % o4_span)) as u8;
    let q2 = q1 / o4_span;
    let octet6_a = ((q2 * 4 + 2) & 0xFE) as u8;
    let octet6_b = octet6_a.wrapping_add(2) & 0xFE;
    (
        format!(
            "{:02x}:{:02x}:{:02x}:{octet4:02x}:{octet5:02x}:{octet6_a:02x}",
            oui_a[0], oui_a[1], oui_a[2]
        ),
        format!(
            "{:02x}:{:02x}:{:02x}:{octet4:02x}:{octet5:02x}:{octet6_b:02x}",
            oui_b[0], oui_b[1], oui_b[2]
        ),
    )
}

/// Formats a `host <name> { ... }` block with optional IP and optional L2 address lines.
fn format_host_block(name: &str, ip_addr: Option<&str>, l2_addr: Option<&str>) -> String {
    match (ip_addr, l2_addr) {
        (Some(ip), Some(addr)) => format!("host {name} {{ ip {ip} mac {addr} }}"),
        (Some(ip), None) => format!("host {name} {{ ip {ip} }}"),
        (None, Some(addr)) => format!("host {name} {{ mac {addr} }}"),
        (None, None) => panic!("host block requires at least ip or mac"),
    }
}

/// Formats a minimal standalone two-host `.frasm` program for testing candidate modifiers on `meta`.
fn test_program_for_protocol(
    meta: &ProtocolMeta,
    pool: SplitPool,
    sequence: usize,
    mods: &str,
) -> String {
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let hosts = if !meta.requires_ip() {
        format!("host h1 {{ mac {mac_a} }}\nhost h2 {{ mac {mac_b} }}")
    } else if meta.is_ipv6_only() {
        let (ip_a, ip_b) = next_ipv6_pair(pool, sequence);
        format!("host h1 {{ ip {ip_a} mac {mac_a} }}\nhost h2 {{ ip {ip_b} mac {mac_b} }}")
    } else {
        let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
        format!("host h1 {{ ip {ip_a} mac {mac_a} }}\nhost h2 {{ ip {ip_b} mac {mac_b} }}")
    };
    let suffix = if mods.is_empty() {
        String::new()
    } else {
        format!(" {mods}")
    };
    format!(
        "{hosts}\ncapture {{\n    h1 -> h2 {}{suffix}\n}}",
        meta.keyword
    )
}

/// Parses an unsigned integer bound supporting decimal and `0x` hexadecimal notation.
fn parse_u64_bound(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        u64::from_str(trimmed).ok()
    }
}

/// Synthesizes a valid RFC-5737/1918/documentation-safe `.frasm` argument token for an unwrapped placeholder type.
fn synthesize_inner_type(
    meta: &ProtocolMeta,
    mod_name: &str,
    inner: &str,
    is_quoted: bool,
    pool: SplitPool,
    sequence: usize,
) -> String {
    if let Some((lo_raw, hi_raw)) = inner.split_once("..")
        && let (Some(lo), Some(hi)) = (parse_u64_bound(lo_raw), parse_u64_bound(hi_raw))
    {
        let span = hi.saturating_sub(lo).saturating_add(1);
        let val = lo.saturating_add(((sequence as u64).wrapping_mul(7).wrapping_add(1)) % span);
        let rendered = if !is_quoted && val >= 16 && sequence % 4 == 3 {
            format!("0x{val:x}")
        } else {
            format!("{val}")
        };
        return if is_quoted {
            format!("\"{rendered}\"")
        } else {
            rendered
        };
    }

    match inner {
        "hex12b" => format!(
            "\"0102030405060708{:08x}\"",
            (sequence as u32).wrapping_add(1)
        ),
        "hex" => {
            if mod_name.contains("oui") {
                format!("\"0050{:02x}\"", (sequence % 200) + 1)
            } else if mod_name == "guidprefix" {
                format!(
                    "\"0102030405060708{:08x}\"",
                    (sequence as u32).wrapping_add(1)
                )
            } else {
                match sequence % 3 {
                    0 => format!(
                        "\"{:08x}\"",
                        0x0102_0300u32.wrapping_add((sequence % 250) as u32 + 1)
                    ),
                    1 => format!(
                        "\"0102{:08x}\"",
                        0x0304_0500u32.wrapping_add((sequence % 250) as u32 + 1)
                    ),
                    _ => format!(
                        "\"01020304{:08x}\"",
                        0x0506_0700u32.wrapping_add((sequence % 250) as u32 + 1)
                    ),
                }
            }
        }
        "u8" => {
            let val = if mod_name.contains("ver") || mod_name == "pvno" {
                1 + (sequence % 2)
            } else if mod_name == "ihl" {
                5
            } else {
                1 + (sequence % 120)
            };
            let rendered = if !is_quoted && val >= 16 && sequence % 5 == 4 {
                format!("0x{val:02x}")
            } else {
                format!("{val}")
            };
            if is_quoted {
                format!("\"{rendered}\"")
            } else {
                rendered
            }
        }
        "u16" | "port_u16" => {
            let rendered = if mod_name.contains("ethertype") {
                let et = [0x88b5u16, 0x88b6, 0x88cc, 0x88f7][sequence % 4];
                format!("0x{et:04x}")
            } else if mod_name.contains("port") {
                format!("{}", 1024 + (sequence % 40_000))
            } else {
                let val = 1 + (sequence % 4_000);
                if !is_quoted && val >= 32 && sequence % 5 == 3 {
                    format!("0x{val:04x}")
                } else {
                    format!("{val}")
                }
            };
            if is_quoted {
                format!("\"{rendered}\"")
            } else {
                rendered
            }
        }
        "left_u32" => format!("{}", 1_000 + (sequence % 900)),
        "right_u32" => format!("{}", 2_000 + (sequence % 50_000)),
        "u32" => {
            let val = 1 + (sequence % 100_000);
            let rendered = if !is_quoted && val >= 64 && sequence % 5 == 2 {
                format!("0x{val:x}")
            } else {
                format!("{val}")
            };
            if is_quoted {
                format!("\"{rendered}\"")
            } else {
                rendered
            }
        }
        "u48" | "u64" => {
            let val = 1 + ((sequence as u64).wrapping_mul(13) % 1_000_000);
            if is_quoted {
                format!("\"{val}\"")
            } else {
                format!("{val}")
            }
        }
        "i8" => format!("{}", 1 + (sequence % 60)),
        "i16" => format!("{}", 1 + (sequence % 1_000)),
        "i32" | "i64" => format!("{}", 1 + (sequence % 50_000)),
        "f32" => format!("{}.5", 10 + (sequence % 90)),
        "ipv4" => {
            let ip = if mod_name == "group" || mod_name == "groupaddr" {
                format!(
                    "239.1.{}.{}",
                    (sequence / 250) % 250 + 1,
                    (sequence % 250) + 1
                )
            } else {
                format!("{}.{}", pool.doc_ipv4_prefix(), (sequence % 240) + 10)
            };
            if is_quoted { format!("\"{ip}\"") } else { ip }
        }
        "ipv6" => {
            let ip = if mod_name == "multicastaddr" {
                format!("ff02::{:x}", (sequence % 250) + 1)
            } else {
                next_ipv6_pair(pool, sequence + 7).0
            };
            if is_quoted { format!("\"{ip}\"") } else { ip }
        }
        "ip" => {
            let ip = if meta.is_ipv6_only() {
                next_ipv6_pair(pool, sequence + 7).0
            } else if mod_name == "group" || mod_name == "groupaddr" {
                format!(
                    "239.1.{}.{}",
                    (sequence / 250) % 250 + 1,
                    (sequence % 250) + 1
                )
            } else {
                format!("{}.{}", pool.doc_ipv4_prefix(), (sequence % 240) + 10)
            };
            if is_quoted { format!("\"{ip}\"") } else { ip }
        }
        "mac" => {
            let mac = next_mac_pair(pool, sequence + 11).0;
            if is_quoted { format!("\"{mac}\"") } else { mac }
        }
        "oid" => {
            let oid = format!("1.3.6.1.2.1.1.{}.0", (sequence % 7) + 1);
            if is_quoted { format!("\"{oid}\"") } else { oid }
        }
        _ => {
            let domains = pool.domains();
            let domain = domains[sequence % domains.len()];
            let doc_v4 = pool.doc_ipv4_prefix();
            if mod_name == "endian" {
                "\"l\"".to_string()
            } else if mod_name == "hexlen" {
                "\"000c\"".to_string()
            } else if mod_name == "ackchar" {
                "\"+\"".to_string()
            } else if mod_name.contains("uuid") || mod_name == "actid" || mod_name == "objid" {
                "\"11111111-2222-3333-4444-555555555555\"".to_string()
            } else if mod_name == "ifver" || mod_name == "vers" {
                "\"1.0\"".to_string()
            } else if matches!(
                mod_name,
                "clusterip"
                    | "hostip"
                    | "sourceid"
                    | "remoteaddr"
                    | "serveraddr"
                    | "eid"
                    | "rloc"
                    | "addr"
                    | "prefix"
                    | "nlri"
                    | "withdraw"
                    | "rdata"
            ) {
                format!("\"{doc_v4}.{}\"", (sequence % 240) + 10)
            } else if mod_name == "reqsys" {
                format!("\"{}\"", next_mac_pair(pool, sequence + 5).0)
            } else if mod_name == "targetnetid" || mod_name == "srcnetid" {
                format!("\"{doc_v4}.1.1.1\"")
            } else if mod_name == "obis" {
                "\"1.0.1.8.0.255\"".to_string()
            } else if mod_name == "oid" {
                "\"1.3.6.1.2.1.1.1.0\"".to_string()
            } else if matches!(
                mod_name,
                "uri" | "uripath" | "path" | "selector" | "resource"
            ) {
                format!("\"{}\"", WEB_PATHS[sequence % WEB_PATHS.len()])
            } else if inner == "domain"
                || matches!(
                    mod_name,
                    "hosthdr"
                        | "domain"
                        | "hostname"
                        | "authority"
                        | "sni"
                        | "servername"
                        | "smdp"
                        | "qname"
                        | "queryname"
                )
            {
                format!("\"svc-{}.{domain}\"", sequence % 90)
            } else if inner == "addr" || matches!(mod_name, "mailfrom" | "rcptto") {
                format!("\"ops{}@{domain}\"", sequence % 90)
            } else if inner == "chan" {
                format!("\"#netops-{}\"", sequence % 40)
            } else if inner == "cql" {
                "\"SELECT key FROM system.local\"".to_string()
            } else if inner == "pass" || mod_name.contains("pass") {
                format!("\"LabPass{:04}\"", sequence % 9_999)
            } else if inner == "name" {
                "\"X-Lab-Trace\"".to_string()
            } else if inner == "val" {
                format!("\"probe-{}\"", sequence % 500)
            } else {
                format!("\"lab-{}-{}\"", meta.keyword, sequence % 200)
            }
        }
    }
}

/// Synthesizes a valid `.frasm` argument token for a single [`ModifierSchema`] placeholder.
fn synthesize_placeholder_arg(
    meta: &ProtocolMeta,
    mod_name: &str,
    placeholder: &str,
    is_quoted: bool,
    pool: SplitPool,
    sequence: usize,
) -> String {
    let inner = placeholder
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim_end_matches('?');
    if inner.contains('|') {
        let raw_opts: Vec<&str> = inner
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<&str> = if raw_opts.len() > 1 {
            raw_opts
                .iter()
                .copied()
                .filter(|&opt| opt != "null")
                .collect()
        } else {
            raw_opts
        };
        let chosen = filtered[sequence % filtered.len()];
        if chosen.bytes().all(|b| b.is_ascii_digit()) {
            return if is_quoted {
                format!("\"{chosen}\"")
            } else {
                chosen.to_string()
            };
        }
        if chosen.contains("..")
            || matches!(
                chosen,
                "u8" | "u16"
                    | "u32"
                    | "u48"
                    | "u64"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "f32"
                    | "str"
                    | "ip"
                    | "ipv4"
                    | "ipv6"
                    | "mac"
                    | "oid"
                    | "hex"
                    | "hex12b"
            )
        {
            return synthesize_inner_type(meta, mod_name, chosen, is_quoted, pool, sequence);
        }
        return if is_quoted {
            format!("\"{chosen}\"")
        } else {
            chosen.to_string()
        };
    }
    synthesize_inner_type(meta, mod_name, inner, is_quoted, pool, sequence)
}

/// Builds a single `<modifier>[ <arg1> ...]` clause from `mod_schema`.
fn synthesize_single_modifier_clause(
    meta: &ProtocolMeta,
    mod_schema: &ModifierSchema,
    pool: SplitPool,
    sequence: usize,
) -> String {
    if mod_schema.arity == 0 {
        return mod_schema.name.clone();
    }
    let mut parts = Vec::with_capacity(mod_schema.arity + 1);
    parts.push(mod_schema.name.clone());
    for (arg_idx, placeholder) in mod_schema.placeholders.iter().enumerate() {
        let quoted = mod_schema.is_quoted.get(arg_idx).copied().unwrap_or(false);
        parts.push(synthesize_placeholder_arg(
            meta,
            &mod_schema.name,
            placeholder,
            quoted,
            pool,
            sequence.wrapping_add(arg_idx * 19),
        ));
    }
    parts.join(" ")
}

/// Schema-driven fail-closed modifier synthesizer covering all non-curated protocols in `ALL_PROTOCOLS`.
fn synthesize_schema_modifiers(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String) {
    let mod_count = schema.modifiers.len();
    assert!(
        mod_count > 0,
        "schema.modifiers must be non-empty for non-curated protocol '{}'",
        meta.keyword
    );
    let step = rng.next_usize(mod_count);

    if mod_count >= 2 && !sequence.is_multiple_of(3) {
        let idx1 = (sequence + step) % mod_count;
        let idx2 = (idx1 + 1 + ((sequence / mod_count) % (mod_count - 1))) % mod_count;
        let m1 = &schema.modifiers[idx1];
        let m2 = &schema.modifiers[idx2];
        let c1 = synthesize_single_modifier_clause(meta, m1, pool, sequence);
        let c2 = synthesize_single_modifier_clause(meta, m2, pool, sequence.wrapping_add(37));
        let combo = format!("{c1} {c2}");
        let probe = test_program_for_protocol(meta, pool, sequence, &combo);
        if frasm_has_only_allowed_ips(&probe) && try_compile(&probe).is_some() {
            return (
                combo,
                format!("{} frame ({}, {})", meta.keyword, m1.name, m2.name),
            );
        }
    }

    for offset in 0..mod_count {
        let m = &schema.modifiers[(sequence + step + offset) % mod_count];
        for attempt in 0..3usize {
            let clause = synthesize_single_modifier_clause(
                meta,
                m,
                pool,
                sequence.wrapping_add(offset * 11 + attempt * 29),
            );
            let probe = test_program_for_protocol(meta, pool, sequence, &clause);
            if frasm_has_only_allowed_ips(&probe) && try_compile(&probe).is_some() {
                return (clause, format!("{} frame ({})", meta.keyword, m.name));
            }
        }
    }

    panic!(
        "failed to synthesize a compiling non-empty modifier variant for '{}'",
        meta.keyword
    );
}

/// Asserts at startup that all `1,175` protocols synthesize a non-empty compiling modifier clause.
fn verify_all_protocol_modifiers(schemas: &BTreeMap<&'static str, ProtocolSchema>) {
    let mut probe_rng = DeterministicRng::new(GENERATOR_SEED ^ 0x5A5A_A5A5_1175_3900);
    for (idx, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let schema = schemas
            .get(meta.keyword)
            .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
        let (mods, desc) =
            protocol_modifier_variant(meta, schema, SplitPool::Train, &mut probe_rng, idx + 1);
        assert!(
            !mods.trim().is_empty() && !desc.trim().is_empty(),
            "empty synthesized modifier variant for '{}'",
            meta.keyword
        );
        let candidate = test_program_for_protocol(meta, SplitPool::Train, idx + 1, &mods);
        assert!(
            frasm_has_only_allowed_ips(&candidate),
            "disallowed IP literal in synthesized modifier variant for '{}'",
            meta.keyword
        );
        assert!(
            try_compile(&candidate).is_some(),
            "synthesized modifier variant failed compilation for '{}'",
            meta.keyword
        );
    }
}

/// Returns a verified non-empty protocol-specific modifier suffix and description for `meta`.
fn protocol_modifier_variant(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String) {
    let keyword = meta.keyword;
    let txid = 0x1000u16.wrapping_add((sequence * 17) as u16);
    let domain = *rng.choose(pool.domains());
    let path = *rng.choose(WEB_PATHS);
    let port = 49152u16.wrapping_add((sequence % 12000) as u16);
    let doc_v4 = pool.doc_ipv4_prefix();
    let (dst_eid, src_eid) = pool.mctp_eids(sequence);
    match keyword {
        "mctp" => (
            format!(
                "dsteid {dst_eid} srceid {src_eid} msgtype {}",
                0x7E - (sequence % 2)
            ),
            format!("MCTP base transport (dsteid {dst_eid}, srceid {src_eid})"),
        ),
        "mctpc" => (
            format!(
                "dsteid {dst_eid} srceid {src_eid} cmd {}",
                1 + (sequence % 6)
            ),
            format!("MCTP Control message (dsteid {dst_eid})"),
        ),
        "pldm" => (
            format!(
                "dsteid {dst_eid} srceid {src_eid} pldmtype {} cmd {}",
                sequence % 4,
                1 + (sequence % 5)
            ),
            format!("PLDM management message (dsteid {dst_eid})"),
        ),
        "spdm" => (
            format!(
                "dsteid {dst_eid} srceid {src_eid} spdmver 16 reqcode {} param1 {}",
                0x81 + (sequence % 4),
                sequence % 4
            ),
            format!("SPDM security message (dsteid {dst_eid})"),
        ),
        "nvmemi" => (
            format!(
                "dsteid {dst_eid} srceid {src_eid} opcode {} dword0 {}",
                sequence % 8,
                sequence % 64
            ),
            format!("NVMe-MI message (dsteid {dst_eid})"),
        ),
        "gopherplus" => {
            let plus = match sequence % 3 {
                0 => "+",
                1 => "$",
                _ => "!",
            };
            (
                format!("selector \"/doc{}\" plusflag \"{plus}\"", sequence % 40),
                format!("Gopher+ request with plusflag '{plus}'"),
            )
        }
        "afp" => {
            let cmd = if sequence.is_multiple_of(2) { 2 } else { 6 };
            (
                format!("dsicmd {cmd} reqid {}", 1 + (sequence % 200)),
                format!("AFP over DSI command {cmd}"),
            )
        }
        "hsms" => (
            format!(
                "sessionid {} stype 5 systembytes {}",
                sequence % 250,
                1 + (sequence % 500)
            ),
            "SEMI E37 HSMS message over TCP 5001".to_string(),
        ),
        "tls" => {
            let group = TLS_KEYSHARE_GROUPS[sequence % TLS_KEYSHARE_GROUPS.len()];
            if sequence % 6 == 4 {
                (
                    format!("serverhello sni \"edge.{domain}\" keyshare \"{group}\""),
                    format!("TLS 1.3 ServerHello with keyshare {group}"),
                )
            } else {
                (
                    format!("clienthello sni \"portal.{domain}\" keyshare \"{group}\""),
                    format!("TLS 1.3 ClientHello with SNI portal.{domain} and keyshare {group}"),
                )
            }
        }
        "ntske" => (
            format!("sni \"nts.{domain}\" aead 15"),
            "NTS-KE key establishment".to_string(),
        ),
        "bhttp" => (
            format!("method \"GET\" authority \"api.{domain}\" path \"{path}\""),
            "Binary HTTP (RFC 9292) request".to_string(),
        ),
        "ohttp" => (
            format!("keyid {} kem 32 kdf 1 aead 1", 1 + (sequence % 200)),
            "Oblivious HTTP (RFC 9458) request".to_string(),
        ),
        "masque" => (
            format!(
                "target \"proxy.{domain}\" targetport 443 contextid {}",
                sequence % 16
            ),
            "MASQUE tunnel request".to_string(),
        ),
        "edhoc" => (
            format!("method 3 suite {} cid {}", sequence % 4, sequence % 250),
            "EDHOC (RFC 9528) handshake".to_string(),
        ),
        "oscore" => (
            format!(
                "piv \"{:02x}\" kid \"{:04x}\"",
                1 + (sequence % 250),
                sequence & 0xFFFF
            ),
            "OSCORE (RFC 8613) protected CoAP".to_string(),
        ),
        "cose" => (
            format!("msgtype \"sign1\" alg 7 payloadbytes \"{:08x}\"", sequence),
            "COSE (RFC 9052) signed object".to_string(),
        ),
        "rdmap" => (
            format!(
                "opcode 0 qn 1 msn {} stag {}",
                1 + (sequence % 64),
                100 + sequence
            ),
            "RDMAP (RFC 5040) RDMA message".to_string(),
        ),
        "someipsd" => (
            format!(
                "serviceid {} instanceid 1 ttl 3 endpointport {}",
                0x100 + (sequence % 200),
                30500 + (sequence % 50)
            ),
            "SOME/IP-SD service discovery".to_string(),
        ),
        "uds" => (
            format!("sid 0x22 subfunc {} sa 14 ta 15", 1 + (sequence % 16)),
            "ISO 14229 UDS diagnostic frame".to_string(),
        ),
        "xcp" => (
            format!("counter {} cmd 0xff", sequence % 250),
            "ASAM XCP calibration command".to_string(),
        ),
        "sgp22" => (
            format!(
                "smdp \"smdp.{domain}\" challenge \"chal{}\"",
                sequence % 900
            ),
            "GSMA SGP.22 eSIM provisioning".to_string(),
        ),
        "sgp32" => (
            format!(
                "smdp \"iot.{domain}\" challenge \"iotch{}\"",
                sequence % 900
            ),
            "GSMA SGP.32 IoT eSIM provisioning".to_string(),
        ),
        "mavlink" => (
            format!(
                "seq {} sysid {} compid 1 msgid 0",
                sequence % 250,
                1 + (sequence % 100)
            ),
            "MAVLink v2 telemetry heartbeat".to_string(),
        ),
        "derp" => (
            format!("frametype 1 serverkey \"{:064x}\"", sequence as u128 + 1),
            "DERP relay frame".to_string(),
        ),
        "hsrp" => (
            format!("vip {doc_v4}.{}", (sequence % 100) + 1),
            "HSRP virtual router hello".to_string(),
        ),
        "glbp" => (
            format!("vip {doc_v4}.{}", (sequence % 100) + 101),
            "GLBP virtual gateway hello".to_string(),
        ),
        "dnp3" => (
            format!(
                "read src {} dst {} group 1 variation 2",
                (sequence % 20) + 1,
                (sequence % 20) + 21
            ),
            "DNP3 read request (IEEE 1815 CRC 0xA6BC)".to_string(),
        ),
        "dnp3sa" => (
            format!(
                "appfunc {}",
                if sequence.is_multiple_of(2) { 120 } else { 129 }
            ),
            "DNP3 Secure Authentication message".to_string(),
        ),
        "turn" => (
            "channeldata".to_string(),
            "TURN ChannelData frame".to_string(),
        ),
        "rdp" => (
            "mcs width 1024 height 768".to_string(),
            "RDP MCS Connect-Initial 1024x768".to_string(),
        ),
        "smb" => (
            format!(
                "create share \"logs\" filename \"trace-{}.pcap\"",
                sequence % 50
            ),
            "SMB2 CREATE file request".to_string(),
        ),
        "socks" => match sequence % 2 {
            0 => (
                "greeting version 5".to_string(),
                "SOCKS5 greeting".to_string(),
            ),
            _ => (
                format!(
                    "connect addr \"{doc_v4}.{}\" targetport {}",
                    (sequence % 200) + 10,
                    8000 + (sequence % 500)
                ),
                "SOCKS5 CONNECT request".to_string(),
            ),
        },
        "tcp" => match sequence % 5 {
            0 => ("syn".to_string(), "TCP SYN".to_string()),
            1 => (
                format!("syn srcport {port} dstport 443 win 65535 mss 1460"),
                format!("TCP SYN from port {port} to 443 with MSS 1460"),
            ),
            2 => (
                "ack win 32768 wscale 7 sackperm".to_string(),
                "TCP ACK with window scaling and SACK permitted".to_string(),
            ),
            3 => (
                format!("psh ack dstport 8080 tsval {}", 1000 + sequence),
                "TCP PSH+ACK to port 8080 with timestamp".to_string(),
            ),
            _ => ("fin ack".to_string(), "TCP FIN+ACK teardown".to_string()),
        },
        "udp" => {
            let dst_port = 49200u16.wrapping_add((sequence % 10_000) as u16);
            let sample = SAMPLE_PAYLOADS[sequence % SAMPLE_PAYLOADS.len()];
            (
                format!(
                    "srcport {port} dstport {dst_port} payload \"{sample}-{}\"",
                    sequence % 97
                ),
                format!("UDP datagram ({port} -> {dst_port}) with payload"),
            )
        }
        "sctp" => match sequence % 3 {
            0 => ("init".to_string(), "SCTP INIT".to_string()),
            1 => (
                format!(
                    "data vtag {} stream {} ssn {}",
                    100 + sequence,
                    sequence % 4,
                    sequence % 16
                ),
                "SCTP DATA chunk".to_string(),
            ),
            _ => ("heartbeat".to_string(), "SCTP HEARTBEAT".to_string()),
        },
        "dccp" => (
            format!("request servicecode {} cscov 0", 100 + (sequence % 50)),
            "DCCP request".to_string(),
        ),
        "udplite" => (
            format!(
                "coverage {} dstport {}",
                8 + (sequence % 12),
                5000 + (sequence % 200)
            ),
            "UDP-Lite partial checksum coverage".to_string(),
        ),
        "dns" => match sequence % 3 {
            0 => (
                format!("query txid 0x{txid:04x} qname \"api.{domain}\" qtype \"a\""),
                format!("DNS A query for api.{domain}"),
            ),
            1 => (
                format!(
                    "response txid 0x{txid:04x} qname \"svc.{domain}\" qtype \"a\" rdata \"{doc_v4}.{}\"",
                    (sequence % 200) + 1
                ),
                format!("DNS A response for svc.{domain}"),
            ),
            _ => (
                format!("query txid 0x{txid:04x} qname \"mail.{domain}\" qtype \"mx\""),
                format!("DNS MX query for mail.{domain}"),
            ),
        },
        "http" => match sequence % 3 {
            0 => (
                format!("get uri \"{path}\" hosthdr \"web.{domain}\""),
                format!("HTTP GET {path} to web.{domain}"),
            ),
            1 => (
                format!("post uri \"{path}\" hosthdr \"api.{domain}\" body \"state=ok\""),
                format!("HTTP POST {path} to api.{domain}"),
            ),
            _ => (
                "status 200 reason \"OK\" body \"ready\"".to_string(),
                "HTTP 200 OK response".to_string(),
            ),
        },
        "http2" => (
            format!("headers streamid {}", (sequence % 15) * 2 + 1),
            "HTTP/2 HEADERS frame".to_string(),
        ),
        "grpc" => (
            format!(
                "service \"net.v1.Telemetry\" method \"Push\" grpcstatus {}",
                sequence % 2
            ),
            "gRPC service invocation".to_string(),
        ),
        "dtls" => (
            format!("clienthello sni \"edge.{domain}\""),
            format!("DTLS ClientHello with SNI edge.{domain}"),
        ),
        "quic" => (
            format!("initial sni \"quic.{domain}\""),
            format!("QUIC Initial with SNI quic.{domain}"),
        ),
        "snmp1" => (
            format!(
                "get community \"labread{}\" reqid {}",
                sequence % 9,
                100 + sequence
            ),
            "SNMPv1 GET request".to_string(),
        ),
        "snmp2" => match sequence % 2 {
            0 => (
                format!(
                    "trap community \"ops{}\" varbind 1.3.6.1.6.3.1.1.4.1.0 oidval 1.3.6.1.6.3.1.1.5.3",
                    sequence % 9
                ),
                "SNMPv2c linkDown trap".to_string(),
            ),
            _ => (
                format!(
                    "getbulk community \"mon{}\" nonrepeaters 0 maxrepetitions 10 oid 1.3.6.1.2.1.1.1.0",
                    sequence % 9
                ),
                "SNMPv2c GetBulk request".to_string(),
            ),
        },
        "snmp3" => (
            format!(
                "trap user \"netmon{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthPass1234\" priv aes \"PrivPass1234\" oid 1.3.6.1.6.3.1.1.5.3",
                sequence % 9,
                sequence & 0xFF_FFFF
            ),
            "encrypted SNMPv3 authPriv trap".to_string(),
        ),
        "syslog" => (
            format!(
                "severity {} facility 16 hostname \"node-{}.{domain}\" msg \"interface state transition\"",
                sequence % 7,
                sequence % 99
            ),
            "Syslog event message".to_string(),
        ),
        "icmp" => match sequence % 3 {
            0 => ("echorequest".to_string(), "ICMP echo request".to_string()),
            1 => ("echoreply".to_string(), "ICMP echo reply".to_string()),
            _ => ("timeexceeded".to_string(), "ICMP time exceeded".to_string()),
        },
        "arp" => match sequence % 2 {
            0 => ("request".to_string(), "ARP request".to_string()),
            _ => ("reply".to_string(), "ARP reply".to_string()),
        },
        "ndp" => match sequence % 2 {
            0 => (
                "neighborsolicit".to_string(),
                "IPv6 NDP neighbor solicitation".to_string(),
            ),
            _ => (
                "neighboradvert".to_string(),
                "IPv6 NDP neighbor advertisement".to_string(),
            ),
        },
        "bgp" => match sequence % 2 {
            0 => (
                format!("open asn {} holdtime 180", 65000 + (sequence % 500)),
                "BGP OPEN".to_string(),
            ),
            _ => (
                format!("update prefix \"{doc_v4}.0/24\""),
                "BGP UPDATE prefix announcement".to_string(),
            ),
        },
        "ospf" => match sequence % 2 {
            0 => ("hello areaid 0.0.0.0".to_string(), "OSPF Hello".to_string()),
            _ => ("dbd areaid 0.0.0.0".to_string(), "OSPF DBD".to_string()),
        },
        "vxlan" => (
            format!("vni {}", 1000 + (sequence % 5000)),
            "VXLAN tunnel frame".to_string(),
        ),
        "geneve" => (
            format!("vni {}", 2000 + (sequence % 5000)),
            "Geneve tunnel frame".to_string(),
        ),
        "gre" => (
            format!("grekey {}", 100 + sequence),
            "GRE keyed tunnel frame".to_string(),
        ),
        "lldp" => (
            format!(
                "chassisid \"sw-{}\" portid \"Gi1/0/{}\" sysname \"leaf-{}\"",
                sequence % 50,
                (sequence % 48) + 1,
                sequence % 50
            ),
            "LLDP discovery frame".to_string(),
        ),
        "cdp" => (
            format!(
                "deviceid \"core-{}\" portid \"Eth1/{}\" platform \"Switch\"",
                sequence % 30,
                (sequence % 24) + 1
            ),
            "CDP neighbor advertisement".to_string(),
        ),
        "stp" => (
            format!("rstp cost {}", 2000 + (sequence % 20000)),
            "RSTP BPDU".to_string(),
        ),
        "modbus" => (
            format!(
                "txid {} unitid 1 readholdingregisters addr {} count 4",
                (sequence % 1000) + 1,
                (sequence % 400) * 2
            ),
            "Modbus read holding registers".to_string(),
        ),
        "sip" => (
            format!(
                "invite uri \"sip:user{}@{domain}\" from \"<sip:caller@{domain}>\" callid \"call-{sequence}@{domain}\"",
                sequence % 50
            ),
            "SIP INVITE request".to_string(),
        ),
        "mqtt" => (
            format!(
                "publish clientid \"sensor-{}\" topic \"site/rack/{}/temp\"",
                sequence % 99,
                sequence % 20
            ),
            "MQTT publish message".to_string(),
        ),
        "radius" => (
            format!(
                "accessrequest user \"netops{}\" callingid \"00-11-22-33-44-{:02x}\"",
                sequence % 50,
                sequence & 0xFF
            ),
            "RADIUS Access-Request".to_string(),
        ),
        "diameter" => (
            format!(
                "originhost \"mme-{}.{domain}\" realm \"{domain}\" sessionid \"sess-{sequence}\"",
                sequence % 20
            ),
            "Diameter signaling message".to_string(),
        ),
        "rrcp" => (
            format!("authkey {}", 1000 + (sequence % 50000)),
            "RRCP frame with authkey".to_string(),
        ),
        "rldp" => (
            format!("authkey {}", 2000 + (sequence % 50000)),
            "RLDP frame with authkey".to_string(),
        ),
        _ => synthesize_schema_modifiers(meta, schema, pool, rng, sequence),
    }
}

/// Chooses an optional `transport <proto>` override supported by `meta`.
fn choose_transport_override(
    meta: &ProtocolMeta,
    rng: &mut DeterministicRng,
    force_override: bool,
) -> Option<&'static str> {
    let mut candidates = Vec::new();
    for (variant, name) in [
        (TransportProto::Tcp, "tcp"),
        (TransportProto::Udp, "udp"),
        (TransportProto::Sctp, "sctp"),
        (TransportProto::Dccp, "dccp"),
        (TransportProto::Udplite, "udplite"),
    ] {
        if meta.supports_transport(variant) {
            candidates.push(name);
        }
    }
    if candidates.is_empty() {
        return None;
    }
    if force_override || rng.next_usize(4) == 0 {
        Some(*rng.choose(&candidates))
    } else {
        None
    }
}

/// Generates a rich single-protocol `.frasm` program, matching practitioner prompt, and optional
/// minimal bare-skeleton `(user_1, bare_frasm)` seed for 5-turn multi-turn refinement dialogues.
fn build_single_protocol_with_baseline(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    force_style: Option<usize>,
) -> (String, String, Option<(String, String)>) {
    let style = force_style.unwrap_or_else(|| rng.next_usize(12));
    let (host_a, host_b) = *rng.choose(pool.host_pairs());
    let mctp = is_mctp_protocol(meta.protocol);
    let transport_override = if mctp {
        None
    } else if style == 3 {
        choose_transport_override(meta, rng, true)
    } else if style == 8 {
        choose_transport_override(meta, rng, false)
    } else {
        None
    };

    let needs_ip = meta.requires_ip() || transport_override.is_some();
    let use_ipv6 = if !needs_ip || prefers_ipv4_only(meta) {
        false
    } else if meta.is_ipv6_only() {
        true
    } else {
        matches!(style, 1 | 6) || (style == 9 && rng.next_usize(2) == 0)
    };

    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let (host_def_a, host_def_b, topo_desc) = if !needs_ip {
        let label = if mctp {
            "LINUX_SLL2 MCTP"
        } else {
            "Layer 2 MAC-only"
        };
        (
            format_host_block(host_a, None, Some(&mac_a)),
            format_host_block(host_b, None, Some(&mac_b)),
            format!("{label} ({mac_a} -> {mac_b})"),
        )
    } else if use_ipv6 {
        let (ip_a, ip_b) = next_ipv6_pair(pool, sequence);
        if style.is_multiple_of(2) {
            (
                format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
                format_host_block(host_b, Some(&ip_b), Some(&mac_b)),
                format!("IPv6 ({ip_a} -> {ip_b})"),
            )
        } else {
            (
                format_host_block(host_a, Some(&ip_a), None),
                format_host_block(host_b, Some(&ip_b), None),
                format!("IPv6 ({ip_a} -> {ip_b})"),
            )
        }
    } else {
        let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
        if style.is_multiple_of(3) {
            (
                format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
                format_host_block(host_b, Some(&ip_b), Some(&mac_b)),
                format!("IPv4 ({ip_a} -> {ip_b})"),
            )
        } else {
            (
                format_host_block(host_a, Some(&ip_a), None),
                format_host_block(host_b, Some(&ip_b), None),
                format!("IPv4 ({ip_a} -> {ip_b})"),
            )
        }
    };

    let (proto_mods, detail_desc) = if style == 0 && !mctp {
        (String::new(), format!("minimal {}", meta.keyword))
    } else {
        protocol_modifier_variant(meta, schema, pool, rng, sequence)
    };

    let mut modifiers = Vec::new();
    let mut notes = Vec::new();
    if !proto_mods.is_empty() {
        modifiers.push(proto_mods.clone());
    }
    if let Some(transport_name) = transport_override {
        modifiers.push(format!("transport {transport_name}"));
        notes.push(format!("over {transport_name}"));
    }

    if !mctp {
        match style {
            2 => {
                if !matches!(meta.keyword, "vlan" | "qinq" | "mpls") {
                    if sequence.is_multiple_of(3) {
                        let vlan_id = rng.range_u64(2, 4090);
                        let pcp = rng.range_u64(0, 7);
                        modifiers.push(format!("vlan {vlan_id} pcp {pcp}"));
                        notes.push(format!("VLAN {vlan_id} PCP {pcp}"));
                    } else if sequence % 3 == 1 {
                        let outer = rng.range_u64(100, 1500);
                        let inner = rng.range_u64(10, 999);
                        modifiers.push(format!("qinq {outer} innervlan {inner}"));
                        notes.push(format!("QinQ {outer}/{inner}"));
                    } else {
                        let label = rng.range_u64(16, 65000);
                        let exp = rng.range_u64(0, 7);
                        modifiers.push(format!("mpls {label} exp {exp}"));
                        notes.push(format!("MPLS label {label}"));
                    }
                }
            }
            4 if needs_ip => {
                let dscp = rng.range_u64(0, 46);
                let ecn = rng.range_u64(0, 3);
                let ttl = rng.range_u64(1, 255);
                modifiers.push(format!("dscp {dscp} ecn {ecn} ttl {ttl}"));
                notes.push(format!("DSCP {dscp}, ECN {ecn}, TTL {ttl}"));
                if use_ipv6 {
                    let flowlabel = rng.range_u64(1, 100_000);
                    modifiers.push(format!("flowlabel {flowlabel}"));
                    notes.push(format!("flowlabel {flowlabel}"));
                }
            }
            5 => {
                let fault = if needs_ip && !use_ipv6 && sequence.is_multiple_of(4) {
                    "badipchecksum"
                } else if matches!(meta.layer, OsiLayer::L4 | OsiLayer::L7) && sequence % 4 == 1 {
                    "badchecksum"
                } else if matches!(meta.layer, OsiLayer::L4 | OsiLayer::L7) && sequence % 4 == 2 {
                    "nochecksum"
                } else {
                    "badfcs"
                };
                modifiers.push(fault.to_string());
                notes.push(format!("with fault injection {fault}"));
            }
            7 => {
                if !proto_mods.contains("payload ") && !proto_mods.contains("hexpayload ") {
                    if rng.next_usize(2) == 0 {
                        let text = *rng.choose(SAMPLE_PAYLOADS);
                        modifiers.push(format!("payload \"{text}-{}\"", sequence % 97));
                        notes.push("with ASCII payload".to_string());
                    } else {
                        let hex = *rng.choose(SAMPLE_HEX_PAYLOADS);
                        modifiers.push(format!("hexpayload \"{hex}\""));
                        notes.push("with hex payload".to_string());
                    }
                }
                let comment = *rng.choose(SAMPLE_COMMENTS);
                modifiers.push(format!("comment \"{comment} #{}\"", sequence % 999));
                notes.push("with packet comment".to_string());
            }
            9 => {
                let unit = *rng.choose(DURATION_UNITS);
                let value = match unit {
                    "ns" => rng.range_u64(100, 950),
                    "us" => rng.range_u64(5, 900),
                    "ms" => rng.range_u64(1, 500),
                    "s" => rng.range_u64(1, 30),
                    _ => rng.range_u64(1, 5),
                };
                modifiers.push(format!("wait {value}{unit}"));
                notes.push(format!("waiting {value}{unit}"));
            }
            10 => {
                let comment = *rng.choose(SAMPLE_COMMENTS);
                let vlan_id = rng.range_u64(10, 4000);
                if !matches!(meta.keyword, "vlan" | "qinq" | "mpls") {
                    modifiers.push(format!("vlan {vlan_id}"));
                    notes.push(format!("tagged VLAN {vlan_id}"));
                }
                modifiers.push(format!("comment \"{comment}\""));
                let unit = *rng.choose(DURATION_UNITS);
                let value = rng.range_u64(1, 20);
                modifiers.push(format!("wait {value}{unit}"));
                notes.push(format!("gap {value}{unit}"));
            }
            _ => {}
        }
    } else if style % 3 == 1 {
        let comment = *rng.choose(SAMPLE_COMMENTS);
        modifiers.push(format!("comment \"{comment}\""));
        notes.push("with packet comment".to_string());
    }

    let suffix = if modifiers.is_empty() {
        String::new()
    } else {
        format!(" {}", modifiers.join(" "))
    };

    let frasm = if style == 6 || style == 11 {
        let repeat_count = rng.range_u64(2, 4);
        let unit = *rng.choose(DURATION_UNITS);
        let wait_value = rng.range_u64(1, 25);
        let flow_name = format!("{}_flow_{}", meta.keyword, sequence % 97);
        let wait_clause = if suffix.contains(" wait ") {
            String::new()
        } else {
            format!(" wait {wait_value}{unit}")
        };
        let loop_kw = if meta.default_tcp
            || meta.is_native_sctp()
            || matches!(meta.protocol, Protocol::Tcp | Protocol::Sctp)
        {
            notes.push(format!(
                "inside flow {flow_name} repeated with iterations {repeat_count}x"
            ));
            "iterations"
        } else {
            notes.push(format!(
                "inside flow {flow_name} cloned with copies {repeat_count}x"
            ));
            "copies"
        };
        format!(
            "{host_def_a}\n{host_def_b}\nflow {flow_name}(a, b) {{\n    a -> b {}{suffix}{wait_clause}\n}}\ncapture {{\n    {loop_kw} {repeat_count} {{\n        {flow_name}({host_a}, {host_b})\n    }}\n}}",
            meta.keyword
        )
    } else if style == 1 && rng.next_usize(2) == 0 {
        let flow_name = format!("send_{}_{}", meta.keyword, sequence % 53);
        format!(
            "{host_def_a}\n{host_def_b}\nflow {flow_name}(src, dst) {{\n    src -> dst {}{suffix}\n}}\ncapture {{\n    {flow_name}({host_a}, {host_b})\n}}",
            meta.keyword
        )
    } else {
        format!(
            "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
            meta.keyword
        )
    };

    let notes_clause = if notes.is_empty() {
        String::new()
    } else {
        format!(", {}", notes.join(", "))
    };
    let layer = meta.layer.as_str();
    let prompt = match (sequence.wrapping_add(style * 7)) % 24 {
        0 => format!(
            "Craft a .frasm capture sending {detail_desc} ({layer}) from {host_a} to {host_b} over {topo_desc}{notes_clause}."
        ),
        1 => format!(
            "Need a Wireshark dissector test fixture in .frasm: {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        2 => format!(
            "Generate .frasm code for a tshark decode check covering {detail_desc} ({layer}) on {host_a} -> {host_b} ({topo_desc}){notes_clause}."
        ),
        3 => format!(
            "Build a rootless .frasm PCAP fixture to test a Suricata rule on {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        4 => format!(
            "Synthesize a .frasm trace for Zeek analyzer QA: {detail_desc} ({layer}) from {host_a} to {host_b} across {topo_desc}{notes_clause}."
        ),
        5 => format!(
            "Write .frasm packet code reproducing {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause} for Snort signature validation."
        ),
        6 => format!(
            "Reproduce a TAC lab capture in FrameAssembly (.frasm): {detail_desc} ({layer}) from {host_a} to {host_b} using {topo_desc}{notes_clause}."
        ),
        7 => format!(
            "Author a .frasm firewall policy probe emitting {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        8 => format!(
            "Emit deterministic .frasm code for CI packet testing: {detail_desc} ({layer}) across {topo_desc} ({host_a} -> {host_b}){notes_clause}."
        ),
        9 => format!(
            "Create a .frasm program ready for tcpreplay lab injection: {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        10 => format!(
            ".frasm request — {host_a} to {host_b} over {topo_desc}: send {detail_desc} ({layer}){notes_clause}."
        ),
        11 => format!(
            "Draft a FrameAssembly (.frasm) capture for NMS parser testing with {detail_desc} ({layer}) between {host_a} and {host_b} ({topo_desc}){notes_clause}."
        ),
        12 => format!(
            "Provide a clean .frasm seed trace for {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        13 => format!(
            "Compile-ready .frasm SOC training sample: {detail_desc} ({layer}) from {host_a} to {host_b} over {topo_desc}{notes_clause}."
        ),
        14 => format!(
            "Write valid strict-lowercase .frasm code sending {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        15 => format!(
            "Quick .frasm snippet for `frameassembly show`: {detail_desc} ({layer}) on {host_a} -> {host_b} over {topo_desc}{notes_clause}."
        ),
        16 => format!(
            "Offline rootless PCAP repro (.frasm) — no sudo/libpcap: {detail_desc} ({layer}) from {host_a} to {host_b} ({topo_desc}){notes_clause}."
        ),
        17 => format!(
            "Checkmk/Zabbix poller regression fixture in .frasm: {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}{notes_clause}."
        ),
        18 => format!(
            "Drop a standalone .frasm capture for {detail_desc} ({layer}) between {host_a} and {host_b} ({topo_desc}){notes_clause}."
        ),
        19 => format!(
            "Packet-ladder verification target (.frasm): emit {detail_desc} ({layer}) across {topo_desc} from {host_a} to {host_b}{notes_clause}."
        ),
        20 => format!(
            "NDR/SIEM parser test case in FrameAssembly (.frasm): {detail_desc} ({layer}) on {host_a} -> {host_b} over {topo_desc}{notes_clause}."
        ),
        21 => format!(
            "Spin up a deterministic .frasm fixture for {detail_desc} ({layer}) between {host_a} and {host_b} ({topo_desc}){notes_clause}."
        ),
        22 => format!(
            "Vendor interop lab capture (.frasm): send {detail_desc} ({layer}) from {host_a} to {host_b} over {topo_desc}{notes_clause}."
        ),
        _ => format!(
            "Construct an offline .frasm protocol conformance capture for {detail_desc} ({layer}) on {host_a} -> {host_b} ({topo_desc}){notes_clause}."
        ),
    };

    let bare_frasm = format!(
        "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}\n}}",
        meta.keyword
    );

    let (final_prompt, final_frasm) = if frasm_has_only_allowed_ips(&frasm)
        && try_compile(&frasm).is_some()
    {
        (prompt, frasm)
    } else {
        let fallback_mod = if !proto_mods.is_empty() {
            format!(" {proto_mods}")
        } else {
            String::new()
        };
        let candidate = format!(
            "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{fallback_mod}\n}}",
            meta.keyword
        );
        if frasm_has_only_allowed_ips(&candidate) && try_compile(&candidate).is_some() {
            (
                format!(
                    "Write a FrameAssembly (.frasm) program sending {detail_desc} ({layer}) between {host_a} and {host_b} over {topo_desc}."
                ),
                candidate,
            )
        } else {
            (
                format!(
                    "Write a minimal FrameAssembly (.frasm) program sending {} ({layer}) between {host_a} and {host_b} over {topo_desc}.",
                    meta.keyword
                ),
                bare_frasm.clone(),
            )
        }
    };

    let multiturn_seed = if final_frasm != bare_frasm
        && frasm_has_only_allowed_ips(&bare_frasm)
        && try_compile(&bare_frasm).is_some()
    {
        let bare_user_1 = format!(
            "Start with a minimal zero-modifier .frasm skeleton sending {} ({layer}) between {host_a} and {host_b} over {topo_desc}.",
            meta.keyword
        );
        Some((bare_user_1, bare_frasm))
    } else {
        None
    };

    (final_prompt, final_frasm, multiturn_seed)
}

/// Generates a rich single-protocol `.frasm` program and matching practitioner prompt.
fn build_single_protocol_example(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    force_style: Option<usize>,
) -> (String, String) {
    let (prompt, frasm, _) =
        build_single_protocol_with_baseline(meta, schema, pool, rng, sequence, force_style);
    (prompt, frasm)
}

/// Generates a realistic multi-protocol lifecycle `.frasm` program and practitioner instruction.
fn build_multi_protocol_example(
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String, String) {
    let (host_a, host_b) = *rng.choose(pool.host_pairs());
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let domain = *rng.choose(pool.domains());
    let path = *rng.choose(WEB_PATHS);
    let sport = 49152 + ((sequence * 13) % 12000);
    let txid = 0x2000u16.wrapping_add((sequence * 31) as u16);
    let vlan_id = 10 + (sequence % 3000);
    let wait_ms = 1 + (sequence % 25);
    let repeat_count = 2 + (sequence % 3);
    let (dst_eid, src_eid) = pool.mctp_eids(sequence);
    let group = TLS_KEYSHARE_GROUPS[sequence % TLS_KEYSHARE_GROUPS.len()];
    let pqc_group = TLS_KEYSHARE_GROUPS[1 + (sequence % (TLS_KEYSHARE_GROUPS.len() - 1))];
    let doc_v4 = pool.doc_ipv4_prefix();

    let (category, prompt, frasm) = match sequence % 23 {
        0 => (
            "tcp_http_lifecycle",
            format!(
                "Craft a .frasm Wireshark fixture for a TCP 3-way handshake plus HTTP GET {path} and 200 OK between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\nflow web_session(c, s) {{\n    c -> s tcp syn srcport {sport} dstport 80 win 65535 mss 1460 wait {wait_ms}ms\n    c <- s tcp syn ack win 65535 mss 1460 wait {wait_ms}ms\n    c -> s tcp ack wait {wait_ms}ms\n    c -> s http get uri \"{path}\" hosthdr \"web.{domain}\" wait {wait_ms}ms\n    c <- s http status 200 reason \"OK\" body \"ok\" wait {wait_ms}ms\n}}\ncapture {{\n    web_session({host_a}, {host_b})\n}}"
            ),
        ),
        1 => (
            "dns_tls_pqc_workflow",
            format!(
                "Zeek PQC dissector test in .frasm: DNS A lookup for app.{domain} followed by TLS 1.3 ClientHello keyshare {group} between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"app.{domain}\" qtype \"a\" wait {wait_ms}ms\n    {host_a} <- {host_b} dns response txid 0x{txid:04x} qname \"app.{domain}\" qtype \"a\" rdata \"{ip_b}\" wait {wait_ms}ms\n    {host_a} -> {host_b} tls clienthello sni \"app.{domain}\" keyshare \"{group}\" wait {wait_ms}ms\n}}"
            ),
        ),
        2 => (
            "snmpv3_syslog_telemetry",
            format!(
                "NMS lab repro (.frasm): SNMPv3 authPriv linkDown trap and Syslog alert between {host_a} ({ip_a}) and {host_b} ({ip_b}) tagged on VLAN {vlan_id}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {vlan_id} snmp3 trap user \"nms{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthKey12345\" priv aes \"PrivKey12345\" oid 1.3.6.1.6.3.1.1.5.3 wait {wait_ms}ms\n    {host_a} -> {host_b} vlan {vlan_id} syslog severity 3 facility 16 msg \"link state alert {}\"\n}}",
                sequence % 99,
                sequence & 0xFF_FFFF,
                sequence % 500
            ),
        ),
        3 => (
            "industrial_ot_suite",
            format!(
                "Build a .frasm OT/ICS IDS test capture polling Modbus, DNP3 (CRC 0xA6BC), and S7comm between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ot_poll(m, p) {{\n    m -> p modbus txid {} unitid 1 readholdingregisters addr {} count 4 wait {wait_ms}ms\n    m -> p dnp3 read src {} dst {} group 1 variation 2 wait {wait_ms}ms\n    m -> p s7comm readvar wait {wait_ms}ms\n}}\ncapture {{\n    ot_poll({host_a}, {host_b})\n}}",
                (sequence % 900) + 1,
                (sequence % 200) * 2,
                (sequence % 15) + 1,
                (sequence % 15) + 20
            ),
        ),
        4 => (
            "telecom_5g_core",
            format!(
                "TAC 5G core signaling repro in .frasm: NGAP, PFCP, and GTPv2-C session setup between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} ngap ranname \"gnb-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} pfcp nodeid \"smf-{}.{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} gtpc createsessionrequest imsi \"3104101234{:05}\" apn \"5g.{domain}\"\n}}",
                sequence % 99,
                sequence % 50,
                sequence % 99999
            ),
        ),
        5 => (
            "routing_control_plane",
            format!(
                "Synthesize a .frasm routing control-plane trace with BGP, OSPF, and BFD repeated with `iterations {repeat_count}` between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow route_sync(a, b) {{\n    a -> b bgp open asn {} holdtime 180 wait {wait_ms}ms\n    a -> b ospf hello areaid 0.0.0.0 wait {wait_ms}ms\n    a -> b bfd state 3 mydisc 101 yourdisc 202 wait {wait_ms}ms\n}}\ncapture {{\n    iterations {repeat_count} {{\n        route_sync({host_a}, {host_b})\n    }}\n}}",
                65000 + (sequence % 400)
            ),
        ),
        6 => (
            "voip_sip_rtp",
            format!(
                "Need a quick .frasm VoIP capture with SIP INVITE, RTP, and RTCP between {host_a} ({ip_a}) and {host_b} ({ip_b}) on {domain}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} sip invite uri \"sip:callee@{domain}\" from \"<sip:caller@{domain}>\" callid \"call-{sequence}@{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} rtp pt 0 ssrc 0x{:08x} seq {} wait {wait_ms}ms\n    {host_a} -> {host_b} rtcp sr\n}}",
                0x5000_0000 + sequence,
                sequence % 50000
            ),
        ),
        7 => (
            "mctp_mixed_ethernet",
            format!(
                "Multi-IDB PCAPNG test (.frasm): mix Ethernet ICMP ({ip_a} -> {ip_b}) with LINUX_SLL2 PLDM and SPDM (dsteid {dst_eid}, srceid {src_eid})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    {host_a} -> {host_b} pldm dsteid {dst_eid} srceid {src_eid} cmd 1 wait {wait_ms}ms\n    {host_a} -> {host_b} spdm dsteid {dst_eid} srceid {src_eid} reqcode 132\n}}"
            ),
        ),
        8 => (
            "fhrp_multicast_redundancy",
            format!(
                "Create a .frasm first-hop redundancy trace sending HSRP (224.0.0.2) and GLBP (224.0.0.102) hellos from {host_a} ({ip_a})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost hsrp_mcast {{ ip 224.0.0.2 }}\nhost glbp_mcast {{ ip 224.0.0.102 }}\ncapture {{\n    {host_a} -> hsrp_mcast hsrp vip {doc_v4}.1 wait {wait_ms}ms\n    {host_a} -> glbp_mcast glbp vip {doc_v4}.2\n}}"
            ),
        ),
        9 => (
            "qos_qinq_mpls_tunnels",
            format!(
                "tshark tunnel dissector check (.frasm): VXLAN over QinQ, Geneve over MPLS, and keyed GRE between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} qinq {} innervlan {} dscp 46 vxlan vni {} wait {wait_ms}ms\n    {host_a} -> {host_b} mpls {} exp 5 geneve vni {} wait {wait_ms}ms\n    {host_a} -> {host_b} gre grekey {} ttl 64\n}}",
                100 + (sequence % 900),
                10 + (sequence % 500),
                1000 + (sequence % 9000),
                100 + (sequence % 5000),
                2000 + (sequence % 9000),
                500 + (sequence % 900)
            ),
        ),
        10 => (
            "iot_coap_oscore_edhoc",
            format!(
                "Produce a .frasm constrained IoT security exchange with EDHOC, OSCORE, and COSE between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} edhoc method 3 suite 0 cid {} wait {wait_ms}ms\n    {host_a} -> {host_b} oscore piv \"01\" kid \"{:04x}\" wait {wait_ms}ms\n    {host_a} -> {host_b} cose msgtype \"sign1\" alg 7 payloadbytes \"{:08x}\"\n}}",
                sequence % 250,
                (sequence + 7) & 0xFFFF,
                sequence
            ),
        ),
        11 => (
            "l2_campus_discovery",
            format!(
                "Author a Layer 2 .frasm switch discovery capture with LLDP, CDP, RSTP, and LACP between {host_a} ({mac_a}) and {host_b} ({mac_b})."
            ),
            format!(
                "host {host_a} {{ mac {mac_a} }}\nhost {host_b} {{ mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} lldp chassisid \"sw-{}\" portid \"Gi0/{}\" sysname \"acc-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} cdp deviceid \"core-{}\" portid \"Eth1/{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} stp rstp cost {} wait {wait_ms}ms\n    {host_a} -> {host_b} lacp\n}}",
                sequence % 90,
                (sequence % 48) + 1,
                sequence % 90,
                sequence % 30,
                (sequence % 24) + 1,
                2000 + (sequence % 10000)
            ),
        ),
        12 => (
            "automotive_someipsd_uds_xcp",
            format!(
                "Write a .frasm automotive Ethernet diagnostic capture combining SOME/IP-SD, UDS, and XCP between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} someipsd serviceid {} instanceid 1 endpointport 30501 wait {wait_ms}ms\n    {host_a} -> {host_b} uds sid 0x22 subfunc 1 sa 14 ta 15 wait {wait_ms}ms\n    {host_a} -> {host_b} xcp counter {} cmd 0xff\n}}",
                0x100 + (sequence % 120),
                sequence % 250
            ),
        ),
        13 => (
            "web_privacy_bhttp_ohttp_masque",
            format!(
                "Build a .frasm HTTP privacy relay workflow with BHTTP, OHTTP, and MASQUE between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} bhttp method \"GET\" authority \"relay.{domain}\" path \"{path}\" wait {wait_ms}ms\n    {host_a} -> {host_b} ohttp keyid {} kem 32 kdf 1 aead 1 wait {wait_ms}ms\n    {host_a} -> {host_b} masque target \"dst.{domain}\" targetport 443\n}}",
                1 + (sequence % 200)
            ),
        ),
        14 => (
            "ids_negative_checksum_vlan_probe",
            format!(
                "Suricata/Snort negative-checksum QA fixture (.frasm): VLAN {vlan_id} TCP SYN badchecksum, ICMP badipchecksum, and UDP badfcs between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {vlan_id} tcp syn dstport 443 badchecksum wait {wait_ms}ms\n    {host_a} -> {host_b} vlan {vlan_id} icmp echorequest badipchecksum wait {wait_ms}ms\n    {host_a} -> {host_b} vlan {vlan_id} udp dstport {} badfcs\n}}",
                5000 + (sequence % 3000)
            ),
        ),
        15 => (
            "pqc_tls_ntske_time_sync",
            format!(
                "Craft a .frasm authenticated time + PQC TLS capture with NTS-KE, NTP, and TLS 1.3 keyshare {group} between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} ntske sni \"nts.{domain}\" aead 15 wait {wait_ms}ms\n    {host_a} -> {host_b} ntp wait {wait_ms}ms\n    {host_a} -> {host_b} tls clienthello sni \"nts.{domain}\" keyshare \"{group}\"\n}}"
            ),
        ),
        16 => (
            "datacenter_rdma_lldp_fabric",
            format!(
                "Datacenter fabric trace (.frasm): LLDP neighbor frame, RDMAP message, and BFD keepalive between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} lldp chassisid \"leaf-{}\" portid \"Eth1/{}\" sysname \"tor-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} rdmap opcode 0 qn 1 msn {} stag {} wait {wait_ms}ms\n    {host_a} -> {host_b} bfd state 3 mydisc {} yourdisc {}\n}}",
                sequence % 64,
                (sequence % 32) + 1,
                sequence % 64,
                1 + (sequence % 64),
                200 + (sequence % 5000),
                1000 + (sequence % 900),
                2000 + (sequence % 900)
            ),
        ),
        17 => (
            "5g_ran_core_userplane",
            format!(
                "5G RAN/Core end-to-end .frasm capture: NGAP N2 signaling, PFCP N4 session control, and GTP-U N3 user-plane tunnel (QFI {}) between {host_a} ({ip_a}) and {host_b} ({ip_b}).",
                1 + (sequence % 15)
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} ngap ranname \"gnb-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} pfcp nodeid \"smf-{}.{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} gtpu gpdu teid {} qfi {} seqnum {}\n}}",
                100 + (sequence % 900),
                sequence % 80,
                0x1000 + (sequence % 50_000),
                1 + (sequence % 15),
                1 + (sequence % 4_000)
            ),
        ),
        18 => (
            "iec61850_substation_suite",
            format!(
                "IEC 61850 digital substation .frasm fixture: GOOSE trip event, Sampled Values (SV) stream, and MMS read between {host_a} ({ip_a}, {mac_a}) and {host_b} ({ip_b}, {mac_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} goose appid 0x1001 gocbref \"IED{}/LLN0$GO$gcb01\" stnum {} sqnum {} wait {wait_ms}ms\n    {host_a} -> {host_b} sv appid 0x4001 svid \"IED{}MU01\" smpcnt {} smpsynch 2 wait {wait_ms}ms\n    {host_a} -> {host_b} mms read invokeid {} domain \"IED{}\" item \"XCBR1$ST$Pos\"\n}}",
                1 + (sequence % 32),
                1 + (sequence % 50),
                sequence % 100,
                1 + (sequence % 32),
                sequence % 4_000,
                1 + (sequence % 500),
                1 + (sequence % 32)
            ),
        ),
        19 => (
            "datacenter_evpn_vxlan_bgp",
            format!(
                "EVPN/VXLAN leaf-spine fabric .frasm trace: BGP OPEN + route update, VLAN {vlan_id} VXLAN overlay, and BFD session between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} bgp open asn {} holdtime 90 bgpid {doc_v4}.1 wait {wait_ms}ms\n    {host_a} -> {host_b} bgp update prefix \"{doc_v4}.0/24\" community \"65001:{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} vlan {vlan_id} vxlan vni {} wait {wait_ms}ms\n    {host_a} -> {host_b} bfd state 3 mydisc {} yourdisc {}\n}}",
                65100 + (sequence % 400),
                100 + (sequence % 900),
                10_000 + (sequence % 40_000),
                300 + (sequence % 700),
                1300 + (sequence % 700)
            ),
        ),
        20 => (
            "pqc_tls13_snmpv3_secops",
            format!(
                "SecOps PQC + encrypted NMS .frasm capture: TLS 1.3 handshake (`keyshare \"{pqc_group}\"`) plus SNMPv3 `auth sha256` `priv aes` poll between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"secops.{domain}\" ciphersuite 0x1302 alpn \"h2\" keyshare \"{pqc_group}\" wait {wait_ms}ms\n    {host_a} <- {host_b} tls serverhello ciphersuite 0x1302 alpn \"h2\" keyshare \"{pqc_group}\" wait {wait_ms}ms\n    {host_a} -> {host_b} snmp3 get reqid {} user \"secmon{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthKey12345\" priv aes \"PrivKey12345\" varbind 1.3.6.1.2.1.1.5.0 string \"edge-{}.{domain}\"\n}}",
                100 + (sequence % 9_000),
                sequence % 99,
                sequence & 0xFF_FFFF,
                sequence % 200
            ),
        ),
        21 => (
            "multi_idb_mctp_spdm_ethernet",
            format!(
                "Multi-IDB `.pcapng` BMC attestation + Redfish .frasm trace: Ethernet LLDP + HTTP `{path}` mixed with `LINUX_SLL2` MCTP and SPDM (`{src_eid} -> {dst_eid}`) between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} lldp chassisid \"bmc-{}\" portid \"eth0\" sysname \"rack-{}.{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} mctp dsteid {dst_eid} srceid {src_eid} msgtype 126 wait {wait_ms}ms\n    {host_a} -> {host_b} spdm dsteid {dst_eid} srceid {src_eid} spdmver 0x12 reqcode 0x84 comment \"SPDM GET_VERSION\" wait {wait_ms}ms\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"redfish.{domain}\"\n}}",
                sequence % 64,
                sequence % 64
            ),
        ),
        _ => (
            "mctp_full_bmc_management",
            format!(
                "BMC out-of-band LINUX_SLL2 trace (.frasm): MCTP Control, PLDM, SPDM, and NVMe-MI between {host_a} ({mac_a}) and {host_b} ({mac_b}) with EIDs {src_eid} -> {dst_eid}."
            ),
            format!(
                "host {host_a} {{ mac {mac_a} }}\nhost {host_b} {{ mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} mctpc dsteid {dst_eid} srceid {src_eid} cmd 2 wait {wait_ms}ms\n    {host_a} -> {host_b} pldm dsteid {dst_eid} srceid {src_eid} pldmtype 0 cmd 1 wait {wait_ms}ms\n    {host_a} -> {host_b} spdm dsteid {dst_eid} srceid {src_eid} spdmver 16 reqcode 129 param1 0 wait {wait_ms}ms\n    {host_a} -> {host_b} nvmemi dsteid {dst_eid} srceid {src_eid} opcode 1 dword0 {}\n}}",
                sequence % 64
            ),
        ),
    };
    (category.to_string(), prompt, frasm)
}

/// Builds a synthetic capture rich in confidential items, multi-IDB MCTP, coalesced TCP/SCTP, and `CHECKSUM_PARTIAL`.
fn build_sensitive_capture_source(
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String) {
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (ip6_a, ip6_b) = next_ipv6_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let (dst_eid, src_eid) = pool.mctp_eids(sequence);
    let domain = *rng.choose(pool.domains());
    let path = *rng.choose(WEB_PATHS);
    let payload = *rng.choose(SAMPLE_PAYLOADS);
    let hex_payload = *rng.choose(SAMPLE_HEX_PAYLOADS);
    let comment = *rng.choose(SAMPLE_COMMENTS);
    let user_num = (sequence % 900) + 100;
    let txid = 0x4000u16.wrapping_add((sequence * 19) as u16);

    match sequence % 12 {
        0 => (
            format!(
                "Decompile this HTTP and SNMPv2 capture ({ip_a} -> {ip_b}, {domain}) into .frasm and redact all five confidential categories."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 http post uri \"{path}?token=tok{sequence}\" hosthdr \"portal.{domain}\" header \"Authorization\" \"Bearer secret{sequence}\" body \"user=alice{user_num}\" comment \"{comment}\" wait 5ms\n    host1 -> host2 snmp2 get community \"corpComm{user_num}\" varbind 1.3.6.1 string \"device-note-{sequence}\" payload \"{payload}\"\n}}"
            ),
        ),
        1 => (
            format!(
                "Reverse this DNS, TLS, and Syslog capture ({ip_a} -> {ip_b}, {domain}) to .frasm and apply five-category confidentiality redaction."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 dns response txid 0x{txid:04x} qname \"api.{domain}\" qtype \"a\" rdata \"{ip_b}\" wait 4ms\n    host1 -> host2 tls clienthello sni \"vault.{domain}\" wait 4ms\n    host1 -> host2 syslog severity 4 facility 16 hostname \"fw-{user_num}.{domain}\" msg \"login failure user{user_num}\" comment \"{comment}\"\n}}"
            ),
        ),
        2 => (
            format!(
                "Decompile this SNMPv3 authPriv and badchecksum TCP capture ({ip_a} -> {ip_b}) into .frasm and sanitize secrets and comments."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 snmp3 trap user \"admin{user_num}\" engineid \"80001f8880{:06x}\" contextname \"prod\" auth sha256 \"AuthSecret{user_num}\" priv aes \"PrivSecret{user_num}\" oid 1.3.6.1.6.3.1.1.5.3 wait 5ms\n    host1 -> host2 tcp syn badchecksum tcpao \"010203040506{:04x}\" hexpayload \"{hex_payload}\" comment \"{comment}\"\n}}",
                sequence & 0xFF_FFFF,
                sequence & 0xFFFF
            ),
        ),
        3 => (
            format!(
                "Reverse this coalesced TCP HTTP capture ({ip_a} -> {ip_b}, {domain}) into .frasm and scrub headers, bodies, and addresses."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 tcp syn srcport {} dstport 80 wait 2ms\n    host1 <- host2 tcp syn ack wait 2ms\n    host1 -> host2 tcp ack wait 2ms\n    host1 -> host2 http get uri \"{path}\" hosthdr \"app.{domain}\" header \"Cookie\" \"sid=s{sequence}\" wait 2ms\n    host1 <- host2 http status 200 reason \"OK\" body \"secret-body-{sequence}\" comment \"{comment}\"\n}}",
                50000 + (sequence % 10000)
            ),
        ),
        4 => (
            format!(
                "Decompile this multi-linktype Ethernet + LINUX_SLL2 MCTP capture ({ip_a} -> {ip_b}, dsteid {dst_eid}) into .frasm and redact endpoints."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 http get uri \"{path}\" hosthdr \"bmc.{domain}\" header \"Authorization\" \"Bearer bmc{sequence}\" wait 3ms\n    host1 -> host2 pldm dsteid {dst_eid} srceid {src_eid} cmd 1 wait 3ms\n    host1 -> host2 spdm dsteid {dst_eid} srceid {src_eid} reqcode 132 comment \"{comment}\"\n}}"
            ),
        ),
        5 => (
            format!(
                "Reverse this L2 authkey/secret capture ({mac_a} -> {mac_b}) covering RRCP, RLDP, and LLDP into .frasm and redact credentials and discovery IDs."
            ),
            format!(
                "host host1 {{ mac {mac_a} }}\nhost host2 {{ mac {mac_b} }}\ncapture {{\n    host1 -> host2 rrcp authkey {} wait 3ms\n    host1 -> host2 rldp authkey {} wait 3ms\n    host1 -> host2 lldp chassisid \"sw-{user_num}\" portid \"Gi1/0/{}\" sysname \"leaf-{user_num}.{domain}\" comment \"{comment}\"\n}}",
                1000 + (sequence % 60000),
                2000 + (sequence % 60000),
                (sequence % 48) + 1
            ),
        ),
        6 => (
            format!(
                "Decompile this IPv6 DNS, TLS, and HTTP capture ({ip6_a} -> {ip6_b}, {domain}) into .frasm and anonymize all five categories."
            ),
            format!(
                "host host1 {{ ip {ip6_a} mac {mac_a} }}\nhost host2 {{ ip {ip6_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 dns query txid 0x{txid:04x} qname \"v6-{user_num}.{domain}\" qtype \"aaaa\" wait 3ms\n    host1 -> host2 tls clienthello sni \"edge-{user_num}.{domain}\" wait 3ms\n    host1 -> host2 http get uri \"{path}\" hosthdr \"edge-{user_num}.{domain}\" header \"Authorization\" \"Bearer v6tok{sequence}\" comment \"{comment}\"\n}}"
            ),
        ),
        7 => (
            format!(
                "Reverse this coalesced SCTP 5G NGAP + Diameter capture ({ip_a} -> {ip_b}, {domain}) into .frasm and redact subscriber/node metadata."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 ngap ranname \"gnb-{user_num}\" wait 3ms\n    host1 -> host2 diameter originhost \"hss-{user_num}.{domain}\" realm \"{domain}\" sessionid \"sess-{sequence}\" wait 3ms\n    host1 -> host2 gtpc createsessionrequest imsi \"3104101234{:05}\" apn \"iot.{domain}\"\n}}",
                sequence % 99999
            ),
        ),
        8 => (
            format!(
                "Decompile this credential-bearing hpfeeds, foe, and ts2 capture ({ip_a} -> {ip_b}) into .frasm and redact secrets/passwords/privkeys."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 hpfeeds secret \"{:016x}\" wait 3ms\n    host1 -> host2 foe password {} wait 3ms\n    host1 -> host2 ts2 privkey {} comment \"{comment}\"\n}}",
                sequence as u64 + 0xABCD_0001,
                10000 + (sequence % 50000),
                20000 + (sequence % 50000)
            ),
        ),
        9 => (
            format!(
                "Reverse this SIP VoIP, RADIUS, and Beanstalkd body capture ({ip_a} -> {ip_b}, {domain}) into .frasm and scrub URIs, users, and bodies."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 sip invite uri \"sip:user{user_num}@pbx.{domain}\" from \"<sip:caller{user_num}@pbx.{domain}>\" callid \"call-{sequence}@pbx.{domain}\" body \"sdp-{sequence}\" wait 4ms\n    host1 -> host2 radius accessrequest user \"rad{user_num}\" payload \"{payload}\" wait 4ms\n    host1 -> host2 beanstalkd command \"put\" body \"job-payload-{sequence}\"\n}}"
            ),
        ),
        10 => (
            format!(
                "Decompile this SMTP, LDAP, and CHECKSUM_PARTIAL UDP capture ({ip_a} -> {ip_b}, {domain}) into .frasm and sanitize all fields."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 smtp mailfrom \"alice{user_num}@{domain}\" rcptto \"bob{user_num}@{domain}\" body \"internal memo {sequence}\" wait 4ms\n    host1 -> host2 ldap searchreq basedn \"dc=corp,dc=example\" filter \"(uid=alice{user_num})\" wait 4ms\n    host1 -> host2 udp dstport {} nochecksum hexpayload \"{hex_payload}\" comment \"{comment}\"\n}}",
                5000 + (sequence % 2000)
            ),
        ),
        _ => (
            format!(
                "Reverse this DoIP, Modbus, and EAPOL capture ({ip_a} -> {ip_b}, {domain}) into .frasm and redact VIN, identity, and payloads."
            ),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    host1 -> host2 doip vehiclevin vin \"1HGCM82633A{:06}\" wait 4ms\n    host1 -> host2 eapol identity \"tech{user_num}@{domain}\" wait 4ms\n    host1 -> host2 modbus txid {} unitid 1 readholdingregisters addr {} count 2 payload \"{payload}\"\n}}",
                100000 + (sequence % 899999),
                (sequence % 500) + 1,
                (sequence % 100) * 2
            ),
        ),
    }
}

/// Synthesizes a standalone-compilable FrameAssembly v4.0.0 `text_to_frasm` example covering
/// `capture {}`, scoped `config {}`, `random {}`, flat `defaults {}`, RFC 3339 `capturestart`,
/// `mtu`, direct `a..b` ranges, `iterations`, exact-copy `copies`, 15-type `flow`s (incl.
/// `protocol`, `duration`, `string`, and bare `"hex"`), `typing explicit`, `ip random <cidr>`,
/// `host { mac <other_host> }`, `0`-arg/global-host flows, standalone `wait` + `h`/`d`, and all
/// 16 automatic prelude flows (incl. dual-stack `ping` and `tcpreset`).
fn build_v4_text_example(
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    v4_idx: usize,
) -> (String, String) {
    let (host_a, host_b) = match pool {
        SplitPool::Train => *rng.choose(TRAIN_HOST_PAIRS),
        SplitPool::Test => *rng.choose(TEST_HOST_PAIRS),
        SplitPool::Eval => *rng.choose(EVAL_HOST_PAIRS),
    };
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (ip6_a, ip6_b) = next_ipv6_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let seed = 1000u64 + (sequence as u64);
    let port_lo = 49152 + (sequence % 10000);
    let port_hi = port_lo + 1 + (sequence % 3);
    let vlan_id = 10 + (sequence % 3900);
    let wait_ms = 1 + (sequence % 20);
    let wait_hi_ms = wait_ms + 5 + (sequence % 10);
    let epoch_sec = 1_735_689_600u64 + (sequence as u64 % 86_400);
    let rfc_sec = sequence % 60;
    let rfc_min = (sequence / 60) % 60;
    let rfc_hour = (sequence / 3600) % 24;
    let subnet_octet = if pool.is_train() {
        10 + (sequence % 100)
    } else {
        120 + (sequence % 100)
    };
    let domain = format!("svc{sequence}.example");

    match v4_idx % 16 {
        0 => (
            format!(
                "Generate a reproducible v4.0.0 .frasm capture (#{sequence}) with scoped `config {{ random {{ seed {seed} ip 10.{subnet_octet}.0.0/24 wait {wait_ms}ms..{wait_hi_ms}ms payload 16..48 }} }}`, random host IPv4/MACs, and random UDP payload/wait."
            ),
            format!(
                "config {{\n    random {{\n        seed {seed}\n        ip 10.{subnet_octet}.0.0/24\n        wait {wait_ms}ms..{wait_hi_ms}ms\n        payload 16..48\n    }}\n}}\nhost {host_a} {{ ip random mac random }}\nhost {host_b} {{ ip random 10.{subnet_octet}.0.0/24 mac random }}\ncapture {{\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload random wait random\n}}"
            ),
        ),
        1 => (
            format!(
                "Build a v4.0.0 .frasm file (#{sequence}) with scoped `config {{ random {{ seed {seed} }} defaults {{ wait {wait_ms}ms ttl 52 srcport 49152 win random session ipid random packet }} }}` across UDP, ICMP, and TCP SYN."
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    defaults {{\n        wait {wait_ms}ms\n        ttl 52\n        srcport 49152\n        win random session\n        ipid random packet\n    }}\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} udp dstport {port_hi}\n    {host_a} -> {host_b} icmp echorequest\n    {host_b} -> {host_a} icmp echoreply\n    {host_a} -> {host_b} tcp syn dstport 443\n}}"
            ),
        ),
        2 => {
            if sequence.is_multiple_of(2) {
                (
                    format!(
                        "Write a v4.0.0 .frasm program (#{sequence}) setting RFC 3339 `capturestart \"2027-01-01T{rfc_hour:02}:{rfc_min:02}:{rfc_sec:02}Z\"` and `mtu 1500` around a VLAN {vlan_id} ICMP echo between {host_a} and {host_b}."
                    ),
                    format!(
                        "config {{\n    capturestart \"2027-01-01T{rfc_hour:02}:{rfc_min:02}:{rfc_sec:02}Z\"\n    mtu 1500\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {vlan_id} icmp echorequest wait {wait_ms}ms\n    {host_b} -> {host_a} vlan {vlan_id} icmp echoreply\n}}"
                    ),
                )
            } else {
                (
                    format!(
                        "Write a v4.0.0 .frasm program (#{sequence}) setting bare Unix epoch `capturestart {epoch_sec}` and `mtu 1500` around a VLAN {vlan_id} ICMP echo between {host_a} and {host_b}."
                    ),
                    format!(
                        "config {{\n    capturestart {epoch_sec}\n    mtu 1500\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {vlan_id} icmp echorequest wait {wait_ms}ms\n    {host_b} -> {host_a} vlan {vlan_id} icmp echoreply\n}}"
                    ),
                )
            }
        }
        3 => {
            let asc = sequence.is_multiple_of(2);
            let (p_start, p_end, dir_word) = if asc {
                (port_lo, port_hi, "ascending")
            } else {
                (port_hi, port_lo, "descending")
            };
            (
                format!(
                    "Craft a v4.0.0 direct-range capture (#{sequence}) probing {dir_word} TCP `dstport {p_start}..{p_end}` and UDP `ttl 5..3` (no `sweep {{}}` wrapper) from {host_a} to {host_b}."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {p_start}..{p_end} wait {wait_ms}ms\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} ttl 5..3\n}}"
                ),
            )
        }
        4 => {
            let count = 2 + (sequence % 3);
            (
                format!(
                    "Synthesize a stateful TCP burst (#{sequence}) using v4.0.0 `iterations {count}` so sequence numbers advance across each packet between {host_a} and {host_b}."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport 8080 wait {wait_ms}ms\n    {host_b} -> {host_a} tcp syn ack srcport 8080 dstport {port_lo} wait {wait_ms}ms\n    {host_a} -> {host_b} tcp ack srcport {port_lo} dstport 8080 wait {wait_ms}ms\n    iterations {count} {{\n        {host_a} -> {host_b} tcp psh ack payload \"msg{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                ),
            )
        }
        5 => {
            let count = 2 + (sequence % 3);
            (
                format!(
                    "Emit {count} exact byte-identical UDP keepalive copies (#{sequence}) using v4.0.0 `copies {count}` with `{wait_ms}ms` spacing between {host_a} and {host_b}."
                ),
                format!(
                    "config {{ random {{ seed {seed} }} }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    copies {count} {{\n        {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"hb{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                ),
            )
        }
        6 => (
            format!(
                "Write a `typing explicit` v4.0.0 .frasm program (#{sequence}) defining a flow covering all 15 parameter types (`host`, `protocol`, `ip`, `ipv4`, `ipv6`, `cidr`, `netmask`, `mac`, `port`, `vlan`, `duration`, `int`, `string`, `hex` with bare quoted hex, and `oid`)."
            ),
            format!(
                "config {{\n    typing explicit\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nflow typed{sequence}(host a, host b, protocol proto, ip anyip, ipv4 v4, ipv6 v6, cidr pfx, netmask mask, mac hw, port p, vlan v, duration t, int n, string txt, hex raw, oid obj) {{\n    a -> b proto wait t\n    a -> b tcp syn srcport p dstport p win n vlan v\n    a -> b udp payload txt\n    a -> b udp hexpayload raw\n    a -> b arp spa v4 sha hw\n    a -> b snmp2 get oid obj\n    a -> b bgp update prefix pfx\n}}\ncapture {{\n    typed{sequence}({host_a}, {host_b}, icmp, {ip_a}, {ip_b}, {ip6_a}, 10.{subnet_octet}.0.0/24, 255.255.255.0, {mac_a}, {port_lo}, {vlan_id}, {wait_ms}ms, 4096, \"ok{sequence}\", \"deadbeef\", 1.3.6.1.2.1.1.1.0)\n}}"
            ),
        ),
        7 => (
            format!(
                "Model two IPv4 hosts (#{sequence}) behind one shared L2 gateway MAC using v4.0.0 `ip random 10.{subnet_octet}.0.0/24`, `mac random` on {host_a}, and `mac {host_a}` aliasing on {host_b}."
            ),
            format!(
                "config {{ random {{ seed {seed} }} }}\nhost {host_a} {{ ip random 10.{subnet_octet}.0.0/24 mac random }}\nhost {host_b} {{ ip random 10.{subnet_octet}.0.0/24 mac {host_a} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    {host_b} -> {host_a} icmp echoreply\n}}"
            ),
        ),
        8 => {
            let (desc, body) = match sequence % 5 {
                0 => (
                    "TCP handshake, data, `tcpreset`, and close",
                    format!(
                        "tcphandshake({host_a}, {host_b}, {port_lo}, 443)\n    tcpsend({host_a}, {host_b}, {port_lo}, 443, \"ping{sequence}\")\n    tcpreset({host_a}, {host_b}, {port_lo}, 443)\n    tcpclose({host_a}, {host_b}, {port_lo}, 443)"
                    ),
                ),
                1 => (
                    "SCTP 4-way handshake and shutdown",
                    format!(
                        "sctphandshake({host_a}, {host_b}, 2905, 3868)\n    sctpclose({host_a}, {host_b}, 2905, 3868)"
                    ),
                ),
                2 => (
                    "TLS 1.3 handshake",
                    format!("tlshandshake({host_a}, {host_b}, {port_lo}, 8443, \"{domain}\")"),
                ),
                3 => (
                    "SSH-2.0 handshake",
                    format!("sshhandshake({host_a}, {host_b}, {port_lo}, 22)"),
                ),
                _ => (
                    "QUIC v1 handshake",
                    format!("quichandshake({host_a}, {host_b}, {port_lo}, 443, \"{domain}\")"),
                ),
            };
            (
                format!(
                    "Use the automatic v4.0.0 prelude (no `use` statement) for a {desc} (#{sequence}) between {host_a} and {host_b}."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {body}\n}}"
                ),
            )
        }
        9 => match sequence % 5 {
            0 => (
                format!(
                    "Use automatic prelude flow `arpresolve` (#{sequence}) between IPv4 hosts {host_a} and {host_b} (no `use` statement)."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    arpresolve({host_a}, {host_b})\n}}"
                ),
            ),
            1 => (
                format!(
                    "Use automatic prelude flow `ndpresolve` (#{sequence}) between IPv6 hosts {host_a} and {host_b} (no `use` statement)."
                ),
                format!(
                    "host {host_a} {{ ipv6 {ip6_a} mac {mac_a} }}\nhost {host_b} {{ ipv6 {ip6_b} mac {mac_b} }}\ncapture {{\n    ndpresolve({host_a}, {host_b})\n}}"
                ),
            ),
            2 => (
                format!(
                    "Use the unified dual-stack prelude flow `ping` (#{sequence}) for both IPv4 and IPv6 peers (replacing `ping4`/`ping6`)."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nhost v6a_{sequence} {{ ipv6 {ip6_a} }}\nhost v6b_{sequence} {{ ipv6 {ip6_b} }}\ncapture {{\n    ping({host_a}, {host_b})\n    ping(v6a_{sequence}, v6b_{sequence})\n}}"
                ),
            ),
            3 => (
                format!(
                    "Use automatic prelude flows `dhcpdora` and `dhcpsarr` (#{sequence}) for IPv4 and IPv6 lease setup."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nhost d6a_{sequence} {{ ipv6 {ip6_a} }}\nhost d6b_{sequence} {{ ipv6 {ip6_b} }}\ncapture {{\n    dhcpdora({host_a}, {host_b}, {ip_b}, 255.255.255.0)\n    dhcpsarr(d6a_{sequence}, d6b_{sequence}, {ip6_b})\n}}"
                ),
            ),
            _ => (
                format!(
                    "Use automatic prelude flows `dnslookup4` and `dnslookup6` (#{sequence}) to resolve `{domain}`."
                ),
                format!(
                    "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nhost n6a_{sequence} {{ ipv6 {ip6_a} }}\nhost n6b_{sequence} {{ ipv6 {ip6_b} }}\ncapture {{\n    dnslookup4({host_a}, {host_b}, \"{domain}\", {ip_b})\n    dnslookup6(n6a_{sequence}, n6b_{sequence}, \"{domain}\", {ip6_b})\n}}"
                ),
            ),
        },
        10 => (
            format!(
                "Write a v4.0.0 0-argument flow `beacon{sequence}()` (#{sequence}) that references global hosts {host_a} and {host_b} directly inside `capture {{}}`."
            ),
            format!(
                "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nflow beacon{sequence}() {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    {host_b} -> {host_a} icmp echoreply\n}}\ncapture {{\n    beacon{sequence}()\n}}"
            ),
        ),
        11 => (
            format!(
                "Combine automatic prelude flows `tcphandshake`, `ping`, and `tcpreset` (#{sequence}) with standalone `wait` statements using `h` and `d` duration units."
            ),
            format!(
                "config {{ random {{ seed {seed} }} }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, {port_lo}, 443)\n    wait 1h\n    ping({host_a}, {host_b})\n    wait 2d\n    tcpreset({host_a}, {host_b}, {port_lo}, 443)\n}}"
            ),
        ),
        12 => (
            format!(
                "Author a standalone v4.0.0 .frasm script (#{sequence}) ready for `frameassembly reverse -c --save-key lab.key` (and later `--key lab.key`) or `config {{ modules {{ common }} }}` multi-file refactoring, using automatic prelude flows (`arpresolve`, `tcphandshake`, `tcpreset`) and unquoted BGP CIDR `10.{subnet_octet}.0.0/24`."
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    mtu 1500\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    arpresolve({host_a}, {host_b})\n    {host_a} -> {host_b} bgp update prefix 10.{subnet_octet}.0.0/24 wait {wait_ms}ms\n    tcphandshake({host_a}, {host_b}, {port_lo}, 179)\n    tcpreset({host_a}, {host_b}, {port_lo}, 179)\n}}"
            ),
        ),
        13 => (
            format!(
                "Define a typed flow accepting an `ip` range `10.{subnet_octet}.0.1..10.{subnet_octet}.0.3` (#{sequence}) to emit ARP requests across sequential target addresses between {host_a} and {host_b}."
            ),
            format!(
                "config {{ typing explicit }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nflow sweeparp{sequence}(host src, host dst, ip target) {{\n    src -> dst arp spa target wait {wait_ms}ms\n}}\ncapture {{\n    sweeparp{sequence}({host_a}, {host_b}, 10.{subnet_octet}.0.1..10.{subnet_octet}.0.3)\n}}"
            ),
        ),
        14 => (
            format!(
                "Write a `typing explicit` v4.0.0 flow (#{sequence}) parameterized by `protocol p` and invoke it for both `icmp` and `tcp` between {host_a} and {host_b}."
            ),
            format!(
                "config {{ typing explicit }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nflow probeproto{sequence}(host c, host s, protocol p) {{\n    c -> s p wait {wait_ms}ms\n}}\ncapture {{\n    probeproto{sequence}({host_a}, {host_b}, icmp)\n    probeproto{sequence}({host_a}, {host_b}, tcp)\n}}"
            ),
        ),
        _ => (
            format!(
                "Use default coherent LAN random pools (`ip random` on `10.0.0.0/24` and `ipv6 random` on `fd00::/64`) with `defaults {{ srcport 49152 }}`, unified `ping`, and `tcphandshake` (#{sequence})."
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    defaults {{ srcport 49152 }}\n}}\nhost {host_a} {{ ip random mac random }}\nhost {host_b} {{ ip random mac random }}\nhost v6a_{sequence} {{ ipv6 random }}\nhost v6b_{sequence} {{ ipv6 random }}\ncapture {{\n    ping({host_a}, {host_b})\n    ping(v6a_{sequence}, v6b_{sequence})\n    tcphandshake({host_a}, {host_b}, 49152, 443)\n}}"
            ),
        ),
    }
}

/// Generates Dataset 1 (`text_to_frasm`: `14,000` train / `3,000` test).
fn generate_text_to_frasm(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (Vec<TextToFrasmRecord>, Vec<TextToFrasmRecord>) {
    let mut train_records = Vec::with_capacity(TEXT_TO_FRASM_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(TEXT_TO_FRASM_TEST_COUNT);
    let mut seen_local =
        HashSet::with_capacity(TEXT_TO_FRASM_TRAIN_COUNT + TEXT_TO_FRASM_TEST_COUNT);

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            TEXT_TO_FRASM_TRAIN_COUNT,
            &mut train_records,
            "t2f_train",
            1usize,
        ),
        (
            SplitPool::Test,
            TEXT_TO_FRASM_TEST_COUNT,
            &mut test_records,
            "t2f_test",
            50_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                let style = Some((index + tries + usize::from(!pool.is_train()) * 5) % 12);
                let (prompt, frasm) =
                    build_single_protocol_example(meta, schema, pool, rng, sequence, style);
                if seen_local.contains(&frasm) || !frasm_has_only_allowed_ips(&frasm) {
                    continue;
                }
                let artifact = verify_and_compile(&frasm);
                if guard.conflicts(
                    pool.is_train(),
                    &[&prompt],
                    &[&frasm],
                    &[&artifact.first_frame_hex],
                ) {
                    continue;
                }
                let messages = build_sft_chat_messages(
                    SYS_TEXT_TO_FRASM,
                    prompt.clone(),
                    format!("```frameassembly\n{frasm}\n```"),
                );
                seen_local.insert(frasm.clone());
                guard.record(
                    pool.is_train(),
                    &[&prompt],
                    &[&frasm],
                    &[&artifact.first_frame_hex],
                );
                dest.push(TextToFrasmRecord {
                    id: format!("{prefix}_{:05}", dest.len() + 1),
                    split: pool.split_name().to_string(),
                    instruction: prompt,
                    frasm,
                    artifact,
                    messages,
                });
                inserted = true;
            }
        }

        let mut cursor = 0usize;
        let v4_start = if pool.is_train() {
            12_000usize
        } else {
            2_500usize
        };
        let mut v4_idx = 0usize;
        while dest.len() < target_count {
            sequence += 1;
            let (prompt, frasm, multiturn_seed) = if dest.len() >= v4_start {
                let (vp, vf) = build_v4_text_example(pool, rng, sequence, v4_idx);
                v4_idx += 1;
                (vp, vf, None)
            } else if dest.len().is_multiple_of(4) {
                let (_, mp, mf) = build_multi_protocol_example(pool, rng, sequence);
                (mp, mf, None)
            } else {
                let meta = &ALL_PROTOCOLS[cursor % ALL_PROTOCOLS.len()];
                cursor += 1;
                let schema = schemas
                    .get(meta.keyword)
                    .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
                build_single_protocol_with_baseline(meta, schema, pool, rng, sequence, None)
            };
            if seen_local.contains(&frasm) || !frasm_has_only_allowed_ips(&frasm) {
                continue;
            }
            let artifact = verify_and_compile(&frasm);
            let use_multiturn = dest.len() % 6 == 1
                && multiturn_seed
                    .as_ref()
                    .is_some_and(|(_, bare)| !seen_local.contains(bare));
            let messages = if use_multiturn {
                let Some((user_1, bare_frasm)) = multiturn_seed else {
                    unreachable!("checked is_some_and above");
                };
                let user_2 =
                    format!("Refine that capture to satisfy the full specification: {prompt}");
                if guard.conflicts(
                    pool.is_train(),
                    &[&prompt, &user_1, &user_2],
                    &[&frasm, &bare_frasm],
                    &[&artifact.first_frame_hex],
                ) {
                    continue;
                }
                guard.record(
                    pool.is_train(),
                    &[&prompt, &user_1, &user_2],
                    &[&frasm, &bare_frasm],
                    &[&artifact.first_frame_hex],
                );
                build_sft_multiturn_chat_messages(
                    SYS_TEXT_TO_FRASM,
                    user_1,
                    format!("```frameassembly\n{bare_frasm}\n```"),
                    user_2,
                    format!("```frameassembly\n{frasm}\n```"),
                )
            } else {
                if guard.conflicts(
                    pool.is_train(),
                    &[&prompt],
                    &[&frasm],
                    &[&artifact.first_frame_hex],
                ) {
                    continue;
                }
                guard.record(
                    pool.is_train(),
                    &[&prompt],
                    &[&frasm],
                    &[&artifact.first_frame_hex],
                );
                build_sft_chat_messages(
                    SYS_TEXT_TO_FRASM,
                    prompt.clone(),
                    format!("```frameassembly\n{frasm}\n```"),
                )
            };
            seen_local.insert(frasm.clone());
            dest.push(TextToFrasmRecord {
                id: format!("{prefix}_{:05}", dest.len() + 1),
                split: pool.split_name().to_string(),
                instruction: prompt,
                frasm,
                artifact,
                messages,
            });
            if dest.len().is_multiple_of(2_000) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records)
}

/// Generates Dataset 2 (`pcap_decompile_and_redact`: `6,500` train / `2,000` test).
fn generate_decompile_and_redact(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (
    Vec<DecompileRecord>,
    Vec<DecompileRecord>,
    RedactionBucketTotals,
) {
    let options = ConfidentialOptions {
        key: DETERMINISTIC_REDACTION_KEY,
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };

    let mut train_records = Vec::with_capacity(DECOMPILE_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(DECOMPILE_TEST_COUNT);
    let mut seen_reversed = HashSet::with_capacity(DECOMPILE_TRAIN_COUNT + DECOMPILE_TEST_COUNT);
    let mut totals = RedactionBucketTotals::default();

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            DECOMPILE_TRAIN_COUNT,
            &mut train_records,
            "dec_train",
            100_000usize,
        ),
        (
            SplitPool::Test,
            DECOMPILE_TEST_COUNT,
            &mut test_records,
            "dec_test",
            160_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        let mut try_push = |instruction: String,
                            source_frasm: String,
                            target: &mut Vec<DecompileRecord>,
                            allow_local_dup: bool,
                            guard: &mut LeakageGuard|
         -> bool {
            let Some((compiled_frames, host_mappings, emitted_protocols)) =
                try_compile(&source_frasm)
            else {
                return false;
            };
            let pcapng_bytes = serialize_compiled_pcapng(&compiled_frames, &host_mappings);
            let Ok(reverse_output) = reverse_pcap_bytes(&pcapng_bytes) else {
                return false;
            };
            if !frasm_has_only_allowed_ips(&reverse_output.frasm) {
                return false;
            }
            let (first_frame_hex, _) =
                encode_hex_capped(&compiled_frames[0].data, MAX_FIRST_FRAME_HEX_CHARS);

            if !allow_local_dup && seen_reversed.contains(&reverse_output.frasm) {
                return false;
            }
            if guard.conflicts(
                pool.is_train(),
                &[&instruction],
                &[&reverse_output.frasm],
                &[&first_frame_hex],
            ) {
                return false;
            }

            let inventory = scan_confidential_inventory(&reverse_output.frasm)
                .unwrap_or_else(|error| panic!("scan_confidential_inventory failed: {error}"));
            let redacted_frasm = apply_confidential_redaction(&reverse_output.frasm, &options)
                .unwrap_or_else(|error| panic!("apply_confidential_redaction failed: {error}"));
            let user_turn = format!(
                "{instruction}\n\nReversed .frasm:\n```frameassembly\n{}\n```",
                reverse_output.frasm
            );
            if guard.conflicts(pool.is_train(), &[&user_turn], &[&redacted_frasm], &[]) {
                return false;
            }
            let _ = parse_program(&redacted_frasm)
                .unwrap_or_else(|error| panic!("redacted .frasm failed parse_program: {error}"));
            if try_compile(&redacted_frasm).is_none() {
                return false;
            }
            let assistant_turn = format!(
                "Confidential counts: ip={}, mac_and_l2={}, names_and_ids={}, credentials={}, payloads_and_bodies={}\n```frameassembly\n{redacted_frasm}\n```",
                inventory.ip_count,
                inventory.mac_and_l2_count,
                inventory.names_and_ids_count,
                inventory.credentials_count,
                inventory.payloads_and_bodies_count
            );

            seen_reversed.insert(reverse_output.frasm.clone());
            guard.record(
                pool.is_train(),
                &[&instruction, &user_turn],
                &[&reverse_output.frasm, &redacted_frasm],
                &[&first_frame_hex],
            );
            totals.add(&inventory);

            let unique_keywords: BTreeSet<String> = emitted_protocols
                .iter()
                .map(|protocol| protocol_meta(*protocol).keyword.to_string())
                .collect();
            let frame_tuples: Vec<(Vec<u8>, u64, u32)> = compiled_frames
                .iter()
                .map(|frame| (frame.data.clone(), frame.timestamp_ns, frame.linktype))
                .collect();
            let packet_ladder =
                format_packet_ladder_with_linktypes(&frame_tuples, &emitted_protocols);
            let messages = build_sft_chat_messages(SYS_DECOMPILE_REDACT, user_turn, assistant_turn);

            target.push(DecompileRecord {
                id: format!("{prefix}_{:05}", target.len() + 1),
                split: pool.split_name().to_string(),
                instruction,
                first_frame_hex,
                packet_count: compiled_frames.len(),
                packet_ladder,
                reversed_frasm: reverse_output.frasm,
                confidential_counts: inventory,
                redacted_frasm,
                protocols: unique_keywords.into_iter().collect(),
                messages,
            });
            true
        };

        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                let forced_style = if tries >= 4 {
                    Some(0)
                } else {
                    Some((index + tries) % 12)
                };
                let (sample_prompt, sample_frasm) =
                    build_single_protocol_example(meta, schema, pool, rng, sequence, forced_style);
                let instr = match (index + tries) % 6 {
                    0 => format!(
                        "Decompile this {} capture into canonical .frasm and apply five-category confidentiality redaction. Context: {sample_prompt}",
                        meta.keyword
                    ),
                    1 => format!(
                        "TAC ticket sanitization: reverse this {} PCAPNG trace to .frasm and scrub all IPs, MACs, IDs, secrets, and payloads. Context: {sample_prompt}",
                        meta.keyword
                    ),
                    2 => format!(
                        "SOC external sharing audit (`reverse -c`): inventory and redact all five confidential categories on this {} capture. Context: {sample_prompt}",
                        meta.keyword
                    ),
                    3 => format!(
                        "Vendor bug-report capture scrub: decompile this {} trace and emit sanitized .frasm. Context: {sample_prompt}",
                        meta.keyword
                    ),
                    4 => format!(
                        "Incident-response PCAP anonymization: count and redact all 5 confidential field buckets in this reversed {} trace. Context: {sample_prompt}",
                        meta.keyword
                    ),
                    _ => format!(
                        "Pre-upload PCAPNG privacy scrub (`frameassembly reverse -c`): audit and redact this {} capture. Context: {sample_prompt}",
                        meta.keyword
                    ),
                };
                inserted = try_push(instr, sample_frasm, dest, tries >= 8, guard);
            }
        }

        while dest.len() < target_count {
            sequence += 1;
            let (instruction, source_frasm) = build_sensitive_capture_source(pool, rng, sequence);
            let _ = try_push(instruction, source_frasm, dest, false, guard);
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records, totals)
}

/// Builds a verified `(error_category, chosen, rejected, prompt)` tuple for `compiler_dpo_repair`.
fn build_dpo_pair(
    pool: SplitPool,
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String, String, String) {
    if !sequence.is_multiple_of(2) {
        let meta = &ALL_PROTOCOLS[(sequence / 2) % ALL_PROTOCOLS.len()];
        let schema = schemas
            .get(meta.keyword)
            .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
        let (_, sample_frasm) = build_single_protocol_example(
            meta,
            schema,
            pool,
            rng,
            sequence,
            Some(((sequence / 3) % 11) + 1),
        );
        for offset in 0..10usize {
            let variant = ((sequence / 2) % 5) + offset;
            let (cat, rejected, task_prompt) = mutate_for_dpo(meta, schema, &sample_frasm, variant);
            if frasm_has_only_allowed_ips(&rejected)
                && let Err(err) = parse_program(&rejected)
                    .and_then(|program| validate_semantics(&program, &rejected))
                && err
                    .help()
                    .is_some_and(|help| !help.to_string().trim().is_empty())
            {
                return (cat, sample_frasm, rejected, task_prompt);
            }
        }
    }

    let (host_a, host_b) = *rng.choose(pool.host_pairs());
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (ip6_a, ip6_b) = next_ipv6_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let domain = *rng.choose(pool.domains());
    let path = *rng.choose(WEB_PATHS);
    let vlan_id = 10 + (sequence % 3000);
    let inner_vlan = 100 + (sequence % 2000);
    let port = 80 + (sequence % 5000);
    let txid = 0x3000u16.wrapping_add((sequence * 7) as u16);
    let wait_ms = 1 + (sequence % 30);

    match (sequence / 2) % 24 {
        0 => (
            "uppercase_keywords".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn dstport {port}\n}}"
            ),
            format!(
                "HOST {host_a} {{ ip {ip_a} }}\nHOST {host_b} {{ ip {ip_b} }}\nCAPTURE {{\n    {host_a} -> {host_b} TCP SYN dstport {port}\n}}"
            ),
            format!(
                "Fix the uppercase keywords in this .frasm program between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
        ),
        1 => (
            "snake_or_kebab_builtins".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} qinq {vlan_id} innervlan {inner_vlan} icmp echorequest\n}}"
            ),
            if sequence.is_multiple_of(2) {
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} qinq {vlan_id} inner_vlan {inner_vlan} icmp echo_request\n}}"
                )
            } else {
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} qinq {vlan_id} inner-vlan {inner_vlan} icmp echo-request\n}}"
                )
            },
            format!(
                "Repair the snake_case/kebab-case keywords in this .frasm VLAN {vlan_id} program."
            ),
        ),
        2 => (
            "loop_instead_of_iterations".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    iterations {} {{\n        {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    }}\n}}",
                2 + (sequence % 5)
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    loop {} {{\n        {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    }}\n}}",
                2 + (sequence % 5)
            ),
            format!(
                "Fix the invalid loop construct between {host_a} and {host_b} ({ip_a} -> {ip_b})."
            ),
        ),
        3 => (
            "foreign_comments".to_string(),
            format!(
                "// probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}"
            ),
            if sequence.is_multiple_of(2) {
                format!(
                    "# probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}"
                )
            } else {
                format!(
                    "; probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}"
                )
            },
            format!("Convert the invalid comment syntax in this .frasm DNS query for {domain}."),
        ),
        4 => (
            "assignment_punctuation".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn dstport {port} ttl 64\n}}"
            ),
            format!(
                "host {host_a} {{ ip = {ip_a} }}\nhost {host_b} {{ ip = {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn dstport = {port} ttl = 64;\n}}"
            ),
            format!("Remove invalid assignment punctuation for {host_a} ({ip_a}) port {port}."),
        ),
        5 => (
            "single_quotes".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"web.{domain}\"\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get uri '{path}' hosthdr 'web.{domain}'\n}}"
            ),
            format!("Fix the single-quoted HTTP strings targeting web.{domain} ({ip_b})."),
        ),
        6 => (
            "unparameterized_flow".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ping_flow(a, b) {{\n    a -> b icmp echorequest\n}}\ncapture {{\n    ping_flow({host_a}, {host_b})\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ping_flow {{\n    {host_a} -> {host_b} icmp echorequest\n}}\ncapture {{\n    ping_flow\n}}"
            ),
            format!("Add the required flow() parameter list for {host_a} -> {host_b} ({ip_a})."),
        ),
        7 => (
            "missing_capture".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow check_flow(a, b) {{\n    a -> b udp dstport {port}\n}}\ncapture {{\n    check_flow({host_a}, {host_b})\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow check_flow(a, b) {{\n    a -> b udp dstport {port}\n}}"
            ),
            format!("Add the missing capture block invoking check_flow({host_a}, {host_b})."),
        ),
        8 => (
            "modifier_typos".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {} dstport {port} ttl 64\n}}",
                49152 + (sequence % 10000)
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn sport {} dport {port} ttl 64\n}}",
                49152 + (sequence % 10000)
            ),
            format!("Fix the invalid modifier names (sport/dport) targeting {ip_b}:{port}."),
        ),
        9 => (
            "cross_protocol_modifiers".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} udp dstport {port}\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} udp syn dstport {port}\n}}"
            ),
            format!("Remove the TCP-only modifier from this UDP statement to {ip_b}:{port}."),
        ),
        10 => (
            "mixed_address_families".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest\n}}"
            ),
            match sequence % 3 {
                0 => format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip6_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest\n}}"
                ),
                1 => format!(
                    "host {host_a} {{ ip {ip6_a} }}\nhost {host_b} {{ ip {ip6_b} }}\ncapture {{\n    {host_a} -> {host_b} igmp query\n}}"
                ),
                _ => format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} ndp neighborsolicit\n}}"
                ),
            },
            format!("Fix the address-family/layer mismatch between {host_a} and {host_b}."),
        ),
        11 => (
            "out_of_range_numeric".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {vlan_id} dscp 46 dstport {port} udp\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} vlan {} udp\n}}",
                4096 + (sequence % 900)
            ),
            format!("Fix the out-of-range numeric VLAN ID on {host_a} -> {host_b}."),
        ),
        12 => (
            "snmp_version_violations".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp3 trap user \"netmon{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthPass1234\" priv aes \"PrivPass1234\" oid 1.3.6.1.6.3.1.1.5.3\n}}",
                sequence % 90,
                sequence & 0xFF_FFFF
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp3 trap community \"public{}\" oid 1.3.6.1.6.3.1.1.5.3\n}}",
                sequence % 90
            ),
            format!("Resolve the SNMPv3 community/USM mismatch on {ip_a} -> {ip_b}."),
        ),
        13 => (
            "foreign_fasm".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest comment \"replacement for foreign .fasm\"\n}}"
            ),
            format!(
                "; x86 Flat Assembler sample {sequence}\nformat PE GUI 4.0\nentry start\nsection '.text' code readable executable\nstart:\n    ret"
            ),
            format!(
                "Replace this foreign .fasm snippet with a valid .frasm ping between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
        ),
        14 => (
            "bad_arrow_cidr_or_brackets".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn ack dstport {port}\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a}/24 }}\nhost {host_b} {{ ip {ip_b}/24 }}\ncapture {{\n    {host_a} -> {host_b} tcp syn ack dstport {port}\n}}"
            ),
            format!("Remove CIDR masks from host IP declarations ({ip_a}, {ip_b})."),
        ),
        15 => (
            "invalid_gopherplus_plusflag".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} gopherplus selector \"/doc{}\" plusflag \"+\"\n}}",
                sequence % 50
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} gopherplus selector \"/doc{}\" plusflag \"alt\"\n}}",
                sequence % 50
            ),
            format!(
                "Fix the invalid gopherplus plusflag (must start with +, $, or !) on {ip_a} -> {ip_b}."
            ),
        ),
        16 => (
            "invalid_afp_dsicmd".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} afp dsicmd 2 reqid {}\n}}",
                1 + (sequence % 200)
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} afp dsicmd 1 reqid {}\n}}",
                1 + (sequence % 200)
            ),
            format!("Fix the invalid AFP dsicmd (must be 2 or 6) between {host_a} and {host_b}."),
        ),
        17 => (
            "invalid_tls_keyshare".to_string(),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"pqc.{domain}\" keyshare \"secp384r1mlkem1024\"\n}}"
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"pqc.{domain}\" keyshare \"secp384r1mlkem768\"\n}}"
            ),
            format!("Replace the invalid TLS PQC keyshare group name targeting pqc.{domain}."),
        ),
        18 => match (sequence / 24) % 3 {
            0 => (
                "bare_flag_unexpected_arg".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"api.{domain}\"\n}}"
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get \"{path}\" hosthdr \"api.{domain}\"\n}}"
                ),
                format!(
                    "Fix the bare HTTP method flag error (`http get` takes no positional URI; use `uri \"{path}\"`) on {host_a} -> {host_b} ({ip_b})."
                ),
            ),
            1 => (
                "bare_flag_unexpected_arg".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"edge-{}.{domain}\"\n}}",
                    sequence % 200
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello 1 sni \"edge-{}.{domain}\"\n}}",
                    sequence % 200
                ),
                format!(
                    "Remove the unexpected numeric argument after bare flag `tls clienthello` between {host_a} ({ip_a}) and {host_b} ({ip_b})."
                ),
            ),
            _ => (
                "bare_flag_unexpected_arg".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} arp request\n}}"
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} arp request 1\n}}"
                ),
                format!(
                    "Remove the unexpected argument after bare flag `arp request` between {host_a} ({mac_a}) and {host_b} ({mac_b})."
                ),
            ),
        },
        19 => match (sequence / 24) % 3 {
            0 => (
                "multi_arg_modifier_arity".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"api.{domain}\" header \"X-Ops\" \"req-{sequence}\"\n}}"
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"api.{domain}\" header \"X-Ops: req-{sequence}\"\n}}"
                ),
                format!(
                    "Split the single HTTP `header` string into two separate `<name>` `<value>` string arguments targeting api.{domain} ({ip_b})."
                ),
            ),
            1 => (
                "multi_arg_modifier_arity".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp2 get community \"ops{}\" varbind 1.3.6.1.2.1.1.5.0 string \"node-{}.{domain}\"\n}}",
                    sequence % 90,
                    sequence % 250
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp2 get community \"ops{}\" varbind 1.3.6.1.2.1.1.5.0 \"node-{}.{domain}\"\n}}",
                    sequence % 90,
                    sequence % 250
                ),
                format!(
                    "Fix the `snmp2 varbind` arity error by supplying the required `string` SMI value-type keyword on {ip_a} -> {ip_b}."
                ),
            ),
            _ => (
                "multi_arg_modifier_arity".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp3 get user \"mon{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthKey12345\" oid 1.3.6.1.2.1.1.1.0\n}}",
                    sequence % 90,
                    sequence & 0xFF_FFFF
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} snmp3 get user \"mon{}\" engineid \"80001f8880{:06x}\" auth \"AuthKey12345\" oid 1.3.6.1.2.1.1.1.0\n}}",
                    sequence % 90,
                    sequence & 0xFF_FFFF
                ),
                format!(
                    "Add the missing USM hash keyword (`sha256`) to the 2-argument `auth <alg> \"<pass>\"` modifier on {host_a} -> {host_b} ({ip_b})."
                ),
            ),
        },
        20 => match (sequence / 24) % 3 {
            0 => (
                "wave3_semantic_bounds".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"pqc-{}.{domain}\" keyshare \"x25519mlkem768\"\n}}",
                    sequence % 300
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tls clienthello sni \"pqc-{}.{domain}\" keyshare \"kyber512\"\n}}",
                    sequence % 300
                ),
                format!(
                    "Replace invalid draft `tls keyshare \"kyber512\"` with FIPS 203 `\"x25519mlkem768\"` between {host_a} ({ip_a}) and {host_b} ({ip_b})."
                ),
            ),
            1 => (
                "wave3_semantic_bounds".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} gopherplus selector \"/index-{}\" plusflag \"+INFO\"\n}}",
                    sequence % 300
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} gopherplus selector \"/index-{}\" plusflag \"info\"\n}}",
                    sequence % 300
                ),
                format!(
                    "Repair invalid `gopherplus plusflag \"info\"` to `\"+INFO\"` (must begin with `+`, `$`, or `!`) on {ip_a} -> {ip_b}."
                ),
            ),
            _ => (
                "wave3_semantic_bounds".to_string(),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} afp dsicmd 2 reqid {}\n}}",
                    1 + (sequence % 400)
                ),
                format!(
                    "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} afp dsicmd 1 reqid {}\n}}",
                    1 + (sequence % 400)
                ),
                format!(
                    "Fix out-of-bounds `afp dsicmd 1` to `dsicmd 2` (`afp` over DSI allows `2` or `6`) between {host_a} ({ip_a}) and {host_b} ({ip_b})."
                ),
            ),
        },
        _ => {
            let port_hi = port + 2;
            let seed = 4000u64 + (sequence as u64);
            let sub = (sequence / 24 + (sequence / 2) % 3) % 17;
            let (chosen, rejected, task_prompt) = match sub {
                0 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "Migrate obsolete v3 `compile {{}}` block to v4.0.0 `capture {{}}` between {host_a} ({ip_a}) and {host_b} ({ip_b})."
                    ),
                ),
                1 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    copies 2 {{\n        {host_a} -> {host_b} udp srcport 49152 dstport {port} wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    repeat 2 {{\n        {host_a} -> {host_b} udp srcport 49152 dstport {port} wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "Migrate obsolete `repeat 2` to v4.0.0 `copies 2` for exact byte clones on {host_a} -> {host_b} ({ip_b}:{port})."
                    ),
                ),
                2 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    iterations 2 {{\n        {host_a} -> {host_b} tcp psh ack srcport 49152 dstport {port} payload \"it{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    iterate 2 {{\n        {host_a} -> {host_b} tcp psh ack srcport 49152 dstport {port} payload \"it{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "Migrate obsolete `iterate 2` to v4.0.0 `iterations 2` for stateful TCP progression on {host_a} -> {host_b} ({ip_b}:{port})."
                    ),
                ),
                3 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    iterations 2 {{\n        {host_a} -> {host_b} tcp psh ack srcport 49152 dstport {port} payload \"lp{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    loop 2 {{\n        {host_a} -> {host_b} tcp psh ack srcport 49152 dstport {port} payload \"lp{sequence}\" wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "Replace invalid `loop 2` with v4.0.0 `iterations 2` between {host_a} ({ip_a}) and {host_b} ({ip_b})."
                    ),
                ),
                4 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport 49152 dstport {port}..{port_hi} wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    sweep {{\n        {host_a} -> {host_b} tcp syn srcport 49152 dstport {port}..{port_hi} wait {wait_ms}ms\n    }}\n}}"
                    ),
                    format!(
                        "Remove the obsolete `sweep {{}}` wrapper and place `dstport {port}..{port_hi}` directly on the packet statement ({host_a} -> {host_b})."
                    ),
                ),
                5 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport 49152 dstport {port}..{port_hi} wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport 49152 dstport {port}..={port_hi} wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "Replace unsupported inclusive Rust-style range `{port}..={port_hi}` with v4.0.0 `{port}..{port_hi}` on {host_a} -> {host_b}."
                    ),
                ),
                6 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, 49152, {port})\n}}"
                    ),
                    format!(
                        "config {{ use tcp }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, 49152, {port})\n}}"
                    ),
                    format!(
                        "Remove obsolete `use tcp` — v4.0.0 loads `tcphandshake` automatically from the lazy prelude ({host_a} -> {host_b}:{port})."
                    ),
                ),
                7 => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, 49152, {port})\n}}"
                    ),
                    format!(
                        "import \"helpers.frasm\"\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, 49152, {port})\n}}"
                    ),
                    format!(
                        "Remove obsolete top-level `import \"helpers.frasm\"` (local modules use `config {{ modules {{ helpers }} }}`; built-in `tcphandshake` needs no import) between {host_a} and {host_b}."
                    ),
                ),
                8 => (
                    format!(
                        "config {{ mtu 1500 }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "config {{ maxmtu 1500 }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "Rename obsolete `maxmtu 1500` to v4.0.0 `mtu 1500` inside `config {{}}` ({host_a} -> {host_b})."
                    ),
                ),
                9 => (
                    format!(
                        "config {{ random {{ seed {seed} }} }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} udp srcport 49152 dstport {port} payload random\n}}"
                    ),
                    format!(
                        "config {{ randomseed {seed} }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} udp srcport 49152 dstport {port} payload random\n}}"
                    ),
                    format!(
                        "Nest flat `randomseed {seed}` into v4.0.0 `config {{ random {{ seed {seed} }} }}` ({host_a} -> {host_b}:{port})."
                    ),
                ),
                10 => (
                    format!(
                        "config {{ defaults {{ ttl 48 }} }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "config {{ defaultttl 48 }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "Move flat `defaultttl 48` into v4.0.0 `config {{ defaults {{ ttl 48 }} }}` ({host_a} -> {host_b})."
                    ),
                ),
                11 => (
                    format!(
                        "config {{ defaults {{ ttl random session }} }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "config {{ defaults {{ ttl random perconnection }} }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
                    ),
                    format!(
                        "Replace obsolete granularity keyword `perconnection` with v4.0.0 `session` inside `defaults {{}}` ({host_a} -> {host_b})."
                    ),
                ),
                12 => (
                    format!(
                        "config {{ typing explicit }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow p{sequence}(host a, host b, port d) {{\n    a -> b udp dstport d wait {wait_ms}ms\n}}\ncapture {{\n    p{sequence}({host_a}, {host_b}, {port})\n}}"
                    ),
                    format!(
                        "config {{ typing static }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow p{sequence}(host a, host b, port d) {{\n    a -> b udp dstport d wait {wait_ms}ms\n}}\ncapture {{\n    p{sequence}({host_a}, {host_b}, {port})\n}}"
                    ),
                    format!(
                        "Replace obsolete `typing static` with v4.0.0 `typing explicit` for flow `p{sequence}` ({host_a} -> {host_b}:{port})."
                    ),
                ),
                13 => (
                    format!(
                        "host {host_a} {{ ipv4 {ip_a} }}\nhost {host_b} {{ ipv4 {ip_b} }}\ncapture {{\n    ping({host_a}, {host_b})\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ipv4 {ip_a} }}\nhost {host_b} {{ ipv4 {ip_b} }}\ncapture {{\n    ping4({host_a}, {host_b})\n}}"
                    ),
                    format!(
                        "Replace obsolete `ping4` with the unified dual-stack v4.0.0 prelude flow `ping` between IPv4 hosts {host_a} ({ip_a}) and {host_b} ({ip_b})."
                    ),
                ),
                14 => (
                    format!(
                        "host {host_a} {{ ipv6 {ip6_a} }}\nhost {host_b} {{ ipv6 {ip6_b} }}\ncapture {{\n    ping({host_a}, {host_b})\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ipv6 {ip6_a} }}\nhost {host_b} {{ ipv6 {ip6_b} }}\ncapture {{\n    ping6({host_a}, {host_b})\n}}"
                    ),
                    format!(
                        "Replace obsolete `ping6` with the unified dual-stack v4.0.0 prelude flow `ping` between IPv6 hosts {host_a} ({ip6_a}) and {host_b} ({ip6_b})."
                    ),
                ),
                15 => (
                    format!(
                        "config {{ typing explicit }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow msg{sequence}(host a, host b, duration t, string s) {{\n    a -> b udp dstport {port} payload s wait t\n}}\ncapture {{\n    msg{sequence}({host_a}, {host_b}, {wait_ms}ms, \"ok{sequence}\")\n}}"
                    ),
                    format!(
                        "config {{ typing explicit }}\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow msg{sequence}(host a, host b, time t, text s) {{\n    a -> b udp dstport {port} payload s wait t\n}}\ncapture {{\n    msg{sequence}({host_a}, {host_b}, {wait_ms}ms, \"ok{sequence}\")\n}}"
                    ),
                    format!(
                        "Rename obsolete flow parameter types `time` and `text` to v4.0.0 `duration` and `string` in `msg{sequence}` ({host_a} -> {host_b}:{port})."
                    ),
                ),
                _ => (
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow scan{sequence}(host x, host y, port p) {{\n    x -> y tcp syn srcport p dstport 80..82 wait {wait_ms}ms\n}}\ncapture {{\n    scan{sequence}({host_a}, {host_b}, {port})\n}}"
                    ),
                    format!(
                        "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow scan{sequence}(host x, host y, port p) {{\n    x -> y tcp syn srcport p dstport 80..82 wait {wait_ms}ms\n}}\ncapture {{\n    scan{sequence}({host_a}, {host_b}, {port}..{port_hi})\n}}"
                    ),
                    format!(
                        "Eliminate the forbidden nested-flow range Cartesian product in `scan{sequence}` by passing a single `srcport` `{port}` instead of `{port}..{port_hi}` ({host_a} -> {host_b})."
                    ),
                ),
            };
            (
                "v4_structural_migration".to_string(),
                chosen,
                rejected,
                task_prompt,
            )
        }
    }
}

/// Inserts an underscore into a multi-character `.frasm` modifier keyword to simulate a snake_case LLM hallucination.
fn snake_case_hallucination(name: &str) -> String {
    /// Common trailing English tokens where LLMs hallucinate an underscore separator.
    const SUFFIXES: &[&str] = &[
        "request", "response", "reply", "query", "header", "hdr", "flags", "flag", "type", "code",
        "port", "addr", "len", "num", "seq", "ver", "time", "count", "size", "data", "hex", "str",
        "val", "key", "mac", "ip", "id", "no",
    ];
    for suffix in SUFFIXES {
        if name.len() > suffix.len() + 1 && name.ends_with(suffix) {
            let split_at = name.len() - suffix.len();
            return format!("{}_{}", &name[..split_at], &name[split_at..]);
        }
    }
    let mid = (name.len() / 2).max(1);
    format!("{}_{}", &name[..mid], &name[mid..])
}

/// Applies `transform` to the first directional frame statement line in `chosen` targeting `proto_kw`.
fn mutate_statement_line(
    chosen: &str,
    proto_kw: &str,
    transform: impl FnOnce(&str) -> String,
) -> Option<String> {
    let needle = format!(" {proto_kw}");
    let mut lines: Vec<String> = chosen.lines().map(str::to_string).collect();
    let idx = lines.iter().position(|line| {
        (line.contains(" -> ") || line.contains(" <- ")) && line.contains(&needle)
    })?;
    lines[idx] = transform(&lines[idx]);
    Some(lines.join("\n"))
}

/// Replaces a standalone token `target_tok` inside a single packet statement `line` if present.
fn replace_statement_token(line: &str, target_tok: &str, replacement: &str) -> Option<String> {
    let lead = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let indent = &line[..lead];
    let mut parts: Vec<String> = line[lead..]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let pos = parts.iter().skip(3).position(|tok| tok == target_tok)?;
    parts[pos + 3] = replacement.to_string();
    Some(format!("{indent}{}", parts.join(" ")))
}

/// Builds a protocol-specific failing `.frasm` snippet from a valid `chosen` program across 10 defect categories.
fn mutate_for_dpo(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    chosen: &str,
    variant: usize,
) -> (String, String, String) {
    match variant % 10 {
        0 => {
            let zero_arg_mods: Vec<&ModifierSchema> =
                schema.modifiers.iter().filter(|m| m.arity == 0).collect();
            let (rejected, flag_label) = if !zero_arg_mods.is_empty() {
                let m = zero_arg_mods[variant % zero_arg_mods.len()];
                let try_with_num = |num_lit: &str| {
                    mutate_statement_line(chosen, meta.keyword, |line| {
                        let repl = format!("{} {num_lit}", m.name);
                        replace_statement_token(line, &m.name, &repl)
                            .unwrap_or_else(|| format!("{line} {repl}"))
                    })
                    .unwrap_or_else(|| format!("{chosen}\nbadfcs 1"))
                };
                let cand_one = try_with_num("1");
                let final_cand = if parse_program(&cand_one)
                    .and_then(|p| validate_semantics(&p, &cand_one))
                    .is_err()
                {
                    cand_one
                } else {
                    try_with_num("2")
                };
                (final_cand, m.name.clone())
            } else {
                let fallback_flag = if matches!(meta.layer, OsiLayer::L4 | OsiLayer::L7) {
                    "badchecksum"
                } else if meta.requires_ip() && !meta.is_ipv6_only() && !chosen.contains("::") {
                    "df"
                } else {
                    "badfcs"
                };
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    let repl = format!("{fallback_flag} 1");
                    replace_statement_token(line, fallback_flag, &repl)
                        .unwrap_or_else(|| format!("{line} {repl}"))
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, fallback_flag.to_string())
            };
            (
                "bare_flag_unexpected_arg".to_string(),
                rejected,
                format!(
                    "Remove the unexpected argument passed after bare 0-argument flag `{flag_label}` in this `{}` .frasm program.",
                    meta.keyword
                ),
            )
        }
        1 => {
            let multi_char: Vec<&ModifierSchema> = schema
                .modifiers
                .iter()
                .filter(|m| m.name.len() >= 4)
                .collect();
            let (rejected, bad_kw) = if !multi_char.is_empty() {
                let m = multi_char[variant % multi_char.len()];
                let snake = snake_case_hallucination(&m.name);
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    if let Some(replaced) = replace_statement_token(line, &m.name, &snake) {
                        replaced
                    } else if m.arity == 0 {
                        format!("{line} {snake}")
                    } else {
                        format!("{line} {snake} 1")
                    }
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, snake)
            } else {
                let fallback_snake = if meta.requires_ip() {
                    "src_port 5000"
                } else {
                    "hex_payload \"deadbeef\""
                };
                let label = fallback_snake
                    .split_whitespace()
                    .next()
                    .unwrap_or("src_port")
                    .to_string();
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    format!("{line} {fallback_snake}")
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, label)
            };
            (
                "underscore_modifier".to_string(),
                rejected,
                format!(
                    "Fix the snake_case modifier hallucination `{bad_kw}` in this `{}` .frasm program (built-in keywords use strict lowercase `[a-z0-9]+`).",
                    meta.keyword
                ),
            )
        }
        2 => {
            let two_req_mods: Vec<&ModifierSchema> = schema
                .modifiers
                .iter()
                .filter(|m| {
                    m.arity >= 2
                        && !m.placeholders[0].contains('?')
                        && !m.placeholders[1].contains('?')
                })
                .collect();
            let one_req_mods: Vec<&ModifierSchema> = schema
                .modifiers
                .iter()
                .filter(|m| m.arity >= 1 && !m.placeholders[0].contains('?'))
                .collect();
            let (rejected, mod_label) = if !two_req_mods.is_empty() {
                let m = two_req_mods[variant % two_req_mods.len()];
                let partial = match m.name.as_str() {
                    "sackblock" => "sackblock 1000".to_string(),
                    "varbind" => "varbind 1.3.6.1.2.1.1.1.0".to_string(),
                    "auth" | "priv" => format!("{} \"Pass1234\"", m.name),
                    _ => format!("{} \"X-Incomplete\"", m.name),
                };
                let cand =
                    mutate_statement_line(chosen, meta.keyword, |line| format!("{line} {partial}"))
                        .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, m.name.clone())
            } else if !one_req_mods.is_empty() {
                let m = one_req_mods[variant % one_req_mods.len()];
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    format!("{line} {}", m.name)
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, m.name.clone())
            } else {
                let fallback_mod = if meta.requires_ip() {
                    "dstport"
                } else {
                    "payload"
                };
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    format!("{line} {fallback_mod}")
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, fallback_mod.to_string())
            };
            (
                "multi_arg_modifier_arity".to_string(),
                rejected,
                format!(
                    "Repair the incomplete modifier `{mod_label}` (missing required argument tokens) in this `{}` .frasm statement.",
                    meta.keyword
                ),
            )
        }
        3 => {
            let arg_mods: Vec<&ModifierSchema> =
                schema.modifiers.iter().filter(|m| m.arity >= 1).collect();
            let (rejected, mod_label) = if !arg_mods.is_empty() {
                let m = arg_mods[variant % arg_mods.len()];
                let ph = &m.placeholders[0];
                let primary_bad = if ph.contains("hex") {
                    format!("{} \"zzzz\"", m.name)
                } else if ph.contains("mac") {
                    format!("{} \"zz:zz:zz:zz:zz:zz\"", m.name)
                } else if ph.contains("ip") {
                    format!("{} \"invalid_ip_literal\"", m.name)
                } else if ph.contains("oid") {
                    format!("{} \"99.99999\"", m.name)
                } else if ph.contains('|') && !ph.contains("str") {
                    format!("{} invalidenum99", m.name)
                } else {
                    format!("{} 99999999999999999999999", m.name)
                };
                let cand_primary = mutate_statement_line(chosen, meta.keyword, |line| {
                    format!("{line} {primary_bad}")
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                let final_cand = if parse_program(&cand_primary)
                    .and_then(|p| validate_semantics(&p, &cand_primary))
                    .is_err()
                {
                    cand_primary
                } else {
                    mutate_statement_line(chosen, meta.keyword, |line| {
                        format!("{line} {} \"\\xZZ\"", m.name)
                    })
                    .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1))
                };
                (final_cand, m.name.clone())
            } else {
                let fallback_bad = if meta.requires_ip() {
                    ("dstport 99999999999999999999999", "dstport")
                } else {
                    ("vlan 99999999999999999999999", "vlan")
                };
                let cand = mutate_statement_line(chosen, meta.keyword, |line| {
                    format!("{line} {}", fallback_bad.0)
                })
                .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
                (cand, fallback_bad.1.to_string())
            };
            (
                "out_of_range_numeric_or_enum".to_string(),
                rejected,
                format!(
                    "Fix the out-of-range numeric, hex, or enum argument on `{mod_label}` in this `{}` .frasm program.",
                    meta.keyword
                ),
            )
        }
        4 => {
            let bad_tp = if meta.is_l7() {
                "quic"
            } else if matches!(meta.transport, TransportClass::L2MacOnly) {
                if variant.is_multiple_of(2) {
                    "tcp"
                } else {
                    "udp"
                }
            } else if !meta.supports_transport(TransportProto::Tcp) {
                "tcp"
            } else {
                "sctp"
            };
            let rejected = mutate_statement_line(chosen, meta.keyword, |line| {
                let mut replaced = None;
                for existing in ["tcp", "udp", "sctp", "dccp", "udplite"] {
                    let needle = format!(" transport {existing}");
                    if line.contains(&needle) {
                        replaced = Some(line.replacen(&needle, &format!(" transport {bad_tp}"), 1));
                        break;
                    }
                }
                replaced.unwrap_or_else(|| format!("{line} transport {bad_tp}"))
            })
            .unwrap_or_else(|| chosen.replacen("host ", "HOST ", 1));
            (
                "invalid_transport_override".to_string(),
                rejected,
                format!(
                    "Remove or replace the unsupported `transport {bad_tp}` override on `{}` in this .frasm program.",
                    meta.keyword
                ),
            )
        }
        5 => (
            "uppercase_keyword".to_string(),
            chosen.replacen("host ", "HOST ", 1),
            format!(
                "Fix the uppercase keyword error in this {} .frasm snippet.",
                meta.keyword
            ),
        ),
        6 => (
            "hash_comment".to_string(),
            format!("# comment style error\n{chosen}"),
            format!(
                "Replace the invalid comment syntax in this {} .frasm snippet.",
                meta.keyword
            ),
        ),
        7 => {
            let mutated = chosen.replacen(
                &format!(" {}", meta.keyword),
                &format!(" {}", meta.keyword.to_ascii_uppercase()),
                1,
            );
            let rejected = if mutated == chosen {
                chosen.replacen("host ", "HOST ", 1)
            } else {
                mutated
            };
            (
                "uppercase_protocol".to_string(),
                rejected,
                format!(
                    "Fix the uppercase protocol keyword in this {} .frasm snippet.",
                    meta.keyword
                ),
            )
        }
        8 => (
            "assignment_punctuation".to_string(),
            if chosen.contains("ip ") {
                chosen.replacen("ip ", "ip = ", 1)
            } else {
                chosen.replacen("mac ", "mac = ", 1)
            },
            format!(
                "Remove invalid assignment punctuation from this {} .frasm snippet.",
                meta.keyword
            ),
        ),
        _ => (
            "bad_arrow".to_string(),
            if chosen.contains(" -> ") {
                chosen.replacen(" -> ", " --> ", 1)
            } else {
                chosen.replacen(" <- ", " <-- ", 1)
            },
            format!(
                "Fix the invalid arrow operator in this {} .frasm snippet.",
                meta.keyword
            ),
        ),
    }
}

/// Generates Dataset 3 (`compiler_dpo_repair`: `6,500` train / `2,000` test).
fn generate_dpo_repair(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (Vec<DpoRepairRecord>, Vec<DpoRepairRecord>) {
    let mut train_records = Vec::with_capacity(DPO_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(DPO_TEST_COUNT);
    let mut seen_pairs = HashSet::with_capacity(DPO_TRAIN_COUNT + DPO_TEST_COUNT);

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            DPO_TRAIN_COUNT,
            &mut train_records,
            "dpo_train",
            220_000usize,
        ),
        (
            SplitPool::Test,
            DPO_TEST_COUNT,
            &mut test_records,
            "dpo_test",
            280_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        let mut push_pair = |error_category: String,
                             chosen: String,
                             rejected: String,
                             task_prompt: String,
                             target: &mut Vec<DpoRepairRecord>,
                             guard: &mut LeakageGuard|
         -> bool {
            if seen_pairs.contains(&(chosen.clone(), rejected.clone())) {
                return false;
            }
            if !frasm_has_only_allowed_ips(&chosen) || !frasm_has_only_allowed_ips(&rejected) {
                return false;
            }
            let Ok(err) = parse_program(&rejected)
                .and_then(|program| validate_semantics(&program, &rejected))
                .err()
                .ok_or(())
            else {
                return false;
            };
            let compiler_error = err.to_string();
            let compiler_help = err.help().map(|help| help.to_string()).unwrap_or_default();
            if compiler_help.trim().is_empty() {
                return false;
            }
            let prompt = format!(
                "{task_prompt}\n\nFailing .frasm:\n{rejected}\n\nCompiler error:\n{compiler_error}"
            );
            if guard.conflicts(pool.is_train(), &[&prompt], &[&chosen, &rejected], &[]) {
                return false;
            }
            let chosen_artifact = verify_and_compile(&chosen);
            seen_pairs.insert((chosen.clone(), rejected.clone()));
            guard.record(pool.is_train(), &[&prompt], &[&chosen, &rejected], &[]);
            target.push(DpoRepairRecord {
                id: format!("{prefix}_{:05}", target.len() + 1),
                split: pool.split_name().to_string(),
                prompt,
                chosen,
                rejected,
                error_category,
                compiler_error,
                compiler_help,
                protocols: chosen_artifact.protocols,
            });
            true
        };

        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                let (_, sample_frasm) = build_single_protocol_example(
                    meta,
                    schema,
                    pool,
                    rng,
                    sequence,
                    Some((index + sequence) % 12),
                );
                let base_variant = index + usize::from(!pool.is_train()) * 3 + tries - 1;
                for offset in 0..10usize {
                    let (cat, rejected, task_prompt) =
                        mutate_for_dpo(meta, schema, &sample_frasm, base_variant + offset);
                    if push_pair(
                        cat,
                        sample_frasm.clone(),
                        rejected,
                        task_prompt,
                        dest,
                        guard,
                    ) {
                        inserted = true;
                        break;
                    }
                }
            }
        }

        while dest.len() < target_count {
            sequence += 1;
            let (error_category, chosen, rejected, task_prompt) =
                build_dpo_pair(pool, schemas, rng, sequence);
            let _ = push_pair(error_category, chosen, rejected, task_prompt, dest, guard);
            if dest.len().is_multiple_of(2_000) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records)
}

/// Baseline and edited target `.frasm` pair for `frasm_edit_and_refactor`.
struct EditPairSample {
    /// Edit category label (for example, `vlan_encap` or `flow_copies_refactor`).
    edit_type: String,
    /// Edit instruction describing the transformation from `baseline_frasm` to `target_frasm`.
    instruction: String,
    /// Compiler-verified baseline `.frasm` program.
    baseline_frasm: String,
    /// Compiler-verified edited target `.frasm` program.
    target_frasm: String,
}

/// Builds a baseline `.frasm` + edited target `.frasm` pair for `frasm_edit_and_refactor`.
fn build_edit_pair(
    meta: &ProtocolMeta,
    schema: &ProtocolSchema,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    edit_choice: usize,
) -> EditPairSample {
    let (host_a, host_b) = *rng.choose(pool.host_pairs());
    let mctp = is_mctp_protocol(meta.protocol);
    let needs_ip = meta.requires_ip();
    let use_ipv6 =
        needs_ip && !prefers_ipv4_only(meta) && (meta.is_ipv6_only() || sequence.is_multiple_of(5));
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let (ip_a, ip_b) = if use_ipv6 {
        next_ipv6_pair(pool, sequence)
    } else {
        next_ipv4_pair(pool, sequence)
    };
    let hosts = if needs_ip {
        format!(
            "{}\n{}",
            format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
            format_host_block(host_b, Some(&ip_b), Some(&mac_b))
        )
    } else {
        format!(
            "{}\n{}",
            format_host_block(host_a, None, Some(&mac_a)),
            format_host_block(host_b, None, Some(&mac_b))
        )
    };
    let (mods, _) = protocol_modifier_variant(meta, schema, pool, rng, sequence);
    let mod_suffix = if mods.is_empty() {
        String::new()
    } else {
        format!(" {mods}")
    };
    let baseline_candidate = format!(
        "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{mod_suffix}\n}}",
        meta.keyword
    );
    let (baseline, baseline_mods) = if frasm_has_only_allowed_ips(&baseline_candidate)
        && try_compile(&baseline_candidate).is_some()
    {
        (baseline_candidate, mod_suffix)
    } else {
        (
            format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}\n}}",
                meta.keyword
            ),
            String::new(),
        )
    };

    let options = ConfidentialOptions {
        key: DETERMINISTIC_REDACTION_KEY,
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };

    let candidate: Option<(String, String, String)> = match edit_choice % 9 {
        0 if !mctp && !matches!(meta.keyword, "vlan" | "qinq" | "mpls") => {
            let vlan_id = 10 + (sequence % 4000);
            let pcp = sequence % 8;
            let instr = if sequence.is_multiple_of(2) {
                format!(
                    "Tag this {} .frasm statement between {host_a} and {host_b} with IEEE 802.1Q VLAN {vlan_id} PCP {pcp}.",
                    meta.keyword
                )
            } else {
                format!(
                    "Edit request: add `vlan {vlan_id} pcp {pcp}` trunk tagging to this {} capture ({host_a} -> {host_b}).",
                    meta.keyword
                )
            };
            Some((
                "vlan_encap".to_string(),
                instr,
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} vlan {vlan_id} pcp {pcp}\n}}",
                    meta.keyword
                ),
            ))
        }
        1 if !mctp && !matches!(meta.keyword, "vlan" | "qinq" | "mpls") => {
            let outer = 100 + (sequence % 1500);
            let inner = 10 + (sequence % 900);
            Some((
                "qinq_encap".to_string(),
                format!(
                    "Wrap this {} .frasm statement ({host_a} -> {host_b}) in 802.1ad QinQ outer VLAN {outer} and inner VLAN {inner}.",
                    meta.keyword
                ),
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} qinq {outer} innervlan {inner}\n}}",
                    meta.keyword
                ),
            ))
        }
        2 if !mctp && !matches!(meta.keyword, "vlan" | "qinq" | "mpls") => {
            let label = 16 + (sequence % 60000);
            let exp = sequence % 8;
            Some((
                "mpls_encap".to_string(),
                format!(
                    "Encapsulate this {} .frasm statement ({host_a} -> {host_b}) with MPLS label {label} EXP {exp}.",
                    meta.keyword
                ),
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} mpls {label} exp {exp}\n}}",
                    meta.keyword
                ),
            ))
        }
        3 if !mctp => {
            let tp = if meta.supports_transport(TransportProto::Sctp) {
                Some("sctp")
            } else if meta.supports_transport(TransportProto::Tcp) && !meta.default_tcp {
                Some("tcp")
            } else if meta.supports_transport(TransportProto::Udp) && meta.default_tcp {
                Some("udp")
            } else if meta.supports_transport(TransportProto::Udplite) {
                Some("udplite")
            } else {
                None
            };
            tp.map(|name| {
                (
                    "transport_switch".to_string(),
                    format!("Switch this {} .frasm statement ({host_a} -> {host_b}) to explicit carrier `transport {name}`.", meta.keyword),
                    format!("{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} transport {name}\n}}", meta.keyword),
                )
            })
        }
        4 if !mctp && needs_ip => {
            let ipid = 1000 + (sequence % 60000);
            let frag_off = ((sequence % 40) + 1) * 8;
            Some((
                "ip_fragmentation".to_string(),
                format!(
                    "Configure this {} .frasm packet ({host_a} -> {host_b}) as a non-initial IP fragment with ipid {ipid}, MF set, and fragoffset {frag_off}.",
                    meta.keyword
                ),
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} ipid {ipid} mf fragoffset {frag_off}\n}}",
                    meta.keyword
                ),
            ))
        }
        5 if !mctp => {
            let fault = if needs_ip && !use_ipv6 && sequence.is_multiple_of(3) {
                "badipchecksum"
            } else if matches!(meta.layer, OsiLayer::L4 | OsiLayer::L7) && sequence % 3 == 1 {
                "badchecksum"
            } else {
                "badfcs"
            };
            Some((
                "ids_fault_injection".to_string(),
                format!(
                    "Suricata/Zeek negative-checksum edit: inject `{fault}` into this {} .frasm statement ({host_a} -> {host_b}).",
                    meta.keyword
                ),
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} {fault}\n}}",
                    meta.keyword
                ),
            ))
        }
        6 => {
            let domain = *rng.choose(pool.domains());
            let sensitive_base = format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} comment \"internal-{domain}-{sequence}\"\n}}",
                meta.keyword
            );
            if frasm_has_only_allowed_ips(&sensitive_base)
                && try_compile(&sensitive_base).is_some()
                && let Ok(redacted) = apply_confidential_redaction(&sensitive_base, &options)
                && redacted != sensitive_base
                && try_compile(&redacted).is_some()
            {
                return EditPairSample {
                    edit_type: "confidentiality_scrub".to_string(),
                    instruction: format!(
                        "Scrub all confidential addresses, MACs, identifiers, credentials, and comments from this {} .frasm snippet ({host_a} -> {host_b}).",
                        meta.keyword
                    ),
                    baseline_frasm: sensitive_base,
                    target_frasm: redacted,
                };
            }
            None
        }
        7 if !mctp && needs_ip => {
            let dscp = 10 + (sequence % 38);
            let ttl = 32 + (sequence % 96);
            Some((
                "qos_dscp_ttl_profile".to_string(),
                format!(
                    "Apply QoS marking `dscp {dscp}` and hop limit `ttl {ttl}` to this {} .frasm statement ({host_a} -> {host_b}).",
                    meta.keyword
                ),
                format!(
                    "{hosts}\ncapture {{\n    {host_a} -> {host_b} {}{baseline_mods} dscp {dscp} ttl {ttl}\n}}",
                    meta.keyword
                ),
            ))
        }
        _ => None,
    };

    if let Some((edit_type, instruction, target)) = candidate
        && target != baseline
        && frasm_has_only_allowed_ips(&target)
        && try_compile(&target).is_some()
    {
        return EditPairSample {
            edit_type,
            instruction,
            baseline_frasm: baseline,
            target_frasm: target,
        };
    }

    let repeats = 2 + (sequence % 4);
    let flow_name = format!("{}_batch_{}", meta.keyword, sequence % 97);
    let is_stateful = meta.default_tcp
        || meta.is_native_sctp()
        || matches!(meta.protocol, Protocol::Tcp | Protocol::Sctp);
    let loop_kw = if is_stateful { "iterations" } else { "copies" };
    let target = format!(
        "{hosts}\nflow {flow_name}(a, b) {{\n    a -> b {}{baseline_mods} wait 5ms\n}}\ncapture {{\n    {loop_kw} {repeats} {{\n        {flow_name}({host_a}, {host_b})\n    }}\n}}",
        meta.keyword
    );
    EditPairSample {
        edit_type: if is_stateful {
            "flow_iterations_refactor".to_string()
        } else {
            "flow_copies_refactor".to_string()
        },
        instruction: format!(
            "Refactor this inline {} .frasm statement ({host_a} -> {host_b}) into a parameterized flow `{flow_name}(a, b)` invoked `{loop_kw} {repeats}` times with 5ms spacing.",
            meta.keyword
        ),
        baseline_frasm: baseline,
        target_frasm: target,
    }
}

/// Synthesizes a v4.0.0 refactoring pair (scoped `config {}`, `typing explicit`, direct `a..b`
/// ranges, automatic prelude `tcphandshake`/`tcpreset`, `random {}` ranges, `iterations`, `copies`,
/// or RFC 3339 `capturestart` + standalone `wait`).
fn build_v4_edit_example(
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    v4_idx: usize,
) -> EditPairSample {
    let (host_a, host_b) = match pool {
        SplitPool::Train => *rng.choose(TRAIN_HOST_PAIRS),
        SplitPool::Test => *rng.choose(TEST_HOST_PAIRS),
        SplitPool::Eval => *rng.choose(EVAL_HOST_PAIRS),
    };
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let port_lo = 49152 + (sequence % 9000);
    let port_hi = port_lo + 2;
    let seed = 2000u64 + (sequence as u64);
    let wait_ms = 1 + (sequence % 15);
    let wait_hi_ms = wait_ms + 5 + (sequence % 8);
    let count = 2 + (sequence % 3);
    let subnet_octet = if pool.is_train() {
        10 + (sequence % 100)
    } else {
        120 + (sequence % 100)
    };
    let hosts = format!(
        "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}"
    );
    match v4_idx % 8 {
        0 => EditPairSample {
            edit_type: "v4_add_config_block".to_string(),
            instruction: format!(
                "Add a scoped v4.0.0 `config` block (#{sequence}) with `mtu 1500`, `random {{ seed {seed} }}`, and `defaults {{ wait {wait_ms}ms srcport 49152 }}`."
            ),
            baseline_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"cfg{sequence}\"\n}}"
            ),
            target_frasm: format!(
                "config {{\n    mtu 1500\n    random {{ seed {seed} }}\n    defaults {{\n        wait {wait_ms}ms\n        srcport 49152\n    }}\n}}\n{hosts}\ncapture {{\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"cfg{sequence}\"\n}}"
            ),
        },
        1 => EditPairSample {
            edit_type: "v4_enable_typing_explicit".to_string(),
            instruction: format!(
                "Enable `typing explicit` (#{sequence}) and annotate every parameter in `probe{sequence}` with explicit v4.0.0 types."
            ),
            baseline_frasm: format!(
                "{hosts}\nflow probe{sequence}(a, b, p) {{\n    a -> b tcp syn srcport p dstport 443 wait {wait_ms}ms\n}}\ncapture {{\n    probe{sequence}({host_a}, {host_b}, {port_lo})\n}}"
            ),
            target_frasm: format!(
                "config {{ typing explicit }}\n{hosts}\nflow probe{sequence}(host a, host b, port p) {{\n    a -> b tcp syn srcport p dstport 443 wait {wait_ms}ms\n}}\ncapture {{\n    probe{sequence}({host_a}, {host_b}, {port_lo})\n}}"
            ),
        },
        2 => EditPairSample {
            edit_type: "v4_inline_to_direct_range".to_string(),
            instruction: format!(
                "Collapse these three inline TCP SYN probes (#{sequence}) into a single v4.0.0 direct range `dstport {port_lo}..{port_hi}` (no `sweep {{}}` wrapper)."
            ),
            baseline_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {port_lo} wait {wait_ms}ms\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {} wait {wait_ms}ms\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {port_hi} wait {wait_ms}ms\n}}",
                port_lo + 1
            ),
            target_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {port_lo}..{port_hi} wait {wait_ms}ms\n}}"
            ),
        },
        3 => EditPairSample {
            edit_type: "v4_prelude_tcphandshake_tcpreset".to_string(),
            instruction: format!(
                "Replace this manual 3-way TCP handshake and reset (#{sequence}) with automatic prelude flows `tcphandshake` and `tcpreset` (no `use` statement)."
            ),
            baseline_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport 443\n    {host_b} -> {host_a} tcp syn ack srcport 443 dstport {port_lo}\n    {host_a} -> {host_b} tcp ack srcport {port_lo} dstport 443\n    {host_a} -> {host_b} tcp rst ack srcport {port_lo} dstport 443\n}}"
            ),
            target_frasm: format!(
                "{hosts}\ncapture {{\n    tcphandshake({host_a}, {host_b}, {port_lo}, 443)\n    tcpreset({host_a}, {host_b}, {port_lo}, 443)\n}}"
            ),
        },
        4 => EditPairSample {
            edit_type: "v4_add_random_ranges".to_string(),
            instruction: format!(
                "Switch this fixed UDP probe (#{sequence}) to scoped `config {{ random {{ seed {seed} ip 10.{subnet_octet}.0.0/24 wait {wait_ms}ms..{wait_hi_ms}ms payload 16..32 }} }}` with `ip random` and `payload random wait random`."
            ),
            baseline_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"rnd{sequence}\" wait {wait_ms}ms\n}}"
            ),
            target_frasm: format!(
                "config {{\n    random {{\n        seed {seed}\n        ip 10.{subnet_octet}.0.0/24\n        wait {wait_ms}ms..{wait_hi_ms}ms\n        payload 16..32\n    }}\n}}\nhost {host_a} {{ ip random 10.{subnet_octet}.0.0/24 mac {mac_a} }}\nhost {host_b} {{ ip random 10.{subnet_octet}.0.0/24 mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload random wait random\n}}"
            ),
        },
        5 => EditPairSample {
            edit_type: "v4_inline_to_iterations".to_string(),
            instruction: format!(
                "Collapse these {count} stateful TCP data segments (#{sequence}) into a v4.0.0 `iterations {count}` block so sequence numbers advance."
            ),
            baseline_frasm: {
                let mut body = String::new();
                for _ in 0..count {
                    let _ = writeln!(
                        body,
                        "    {host_a} -> {host_b} tcp psh ack srcport {port_lo} dstport 8080 payload \"d{sequence}\" wait {wait_ms}ms"
                    );
                }
                format!("{hosts}\ncapture {{\n{body}}}")
            },
            target_frasm: format!(
                "{hosts}\ncapture {{\n    iterations {count} {{\n        {host_a} -> {host_b} tcp psh ack srcport {port_lo} dstport 8080 payload \"d{sequence}\" wait {wait_ms}ms\n    }}\n}}"
            ),
        },
        6 => EditPairSample {
            edit_type: "v4_inline_to_copies".to_string(),
            instruction: format!(
                "Collapse these {count} identical UDP keepalives (#{sequence}) into a v4.0.0 `copies {count}` block."
            ),
            baseline_frasm: {
                let mut body = String::new();
                for _ in 0..count {
                    let _ = writeln!(
                        body,
                        "    {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"hb{sequence}\" wait {wait_ms}ms"
                    );
                }
                format!("{hosts}\ncapture {{\n{body}}}")
            },
            target_frasm: format!(
                "{hosts}\ncapture {{\n    copies {count} {{\n        {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"hb{sequence}\" wait {wait_ms}ms\n    }}\n}}"
            ),
        },
        _ => EditPairSample {
            edit_type: "v4_add_capturestart_rfc3339".to_string(),
            instruction: format!(
                "Add RFC 3339 `capturestart \"2027-01-01T00:00:00Z\"`, `mtu 1500`, and a standalone `wait 1h` gap (#{sequence}) between the two ICMP echoes."
            ),
            baseline_frasm: format!(
                "{hosts}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    {host_b} -> {host_a} icmp echoreply\n}}"
            ),
            target_frasm: format!(
                "config {{\n    capturestart \"2027-01-01T00:00:00Z\"\n    mtu 1500\n}}\n{hosts}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    wait 1h\n    {host_b} -> {host_a} icmp echoreply\n}}"
            ),
        },
    }
}

/// Generates Dataset 4 (`frasm_edit_and_refactor`: `6,500` train / `2,500` test).
fn generate_edit_and_refactor(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (Vec<EditRefactorRecord>, Vec<EditRefactorRecord>) {
    let mut train_records = Vec::with_capacity(EDIT_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(EDIT_TEST_COUNT);
    let mut seen_targets = HashSet::with_capacity(EDIT_TRAIN_COUNT + EDIT_TEST_COUNT);

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            EDIT_TRAIN_COUNT,
            &mut train_records,
            "edit_train",
            340_000usize,
        ),
        (
            SplitPool::Test,
            EDIT_TEST_COUNT,
            &mut test_records,
            "edit_test",
            400_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        let mut push_edit = |meta: &ProtocolMeta,
                             schema: &ProtocolSchema,
                             seq: usize,
                             edit_choice: usize,
                             target_vec: &mut Vec<EditRefactorRecord>,
                             guard: &mut LeakageGuard|
         -> bool {
            let EditPairSample {
                edit_type,
                instruction,
                baseline_frasm,
                target_frasm,
            } = build_edit_pair(meta, schema, pool, rng, seq, edit_choice);
            if seen_targets.contains(&target_frasm) {
                return false;
            }
            if !frasm_has_only_allowed_ips(&baseline_frasm)
                || (edit_type != "confidentiality_scrub"
                    && !frasm_has_only_allowed_ips(&target_frasm))
            {
                return false;
            }

            let single_user_turn = format!(
                "{instruction}\n\nBaseline .frasm:\n```frameassembly\n{baseline_frasm}\n```"
            );
            let multiturn_user_1 = if seq.is_multiple_of(5) {
                let host_header: String = baseline_frasm
                    .lines()
                    .take_while(|line| line.starts_with("host "))
                    .collect::<Vec<_>>()
                    .join("\n");
                if host_header.is_empty() {
                    None
                } else {
                    Some(format!(
                        "Draft a baseline FrameAssembly (.frasm) capture for {} ({}) using these endpoints:\n{host_header}",
                        meta.keyword,
                        meta.layer.as_str()
                    ))
                }
            } else {
                None
            };

            if let Some(ref user_1) = multiturn_user_1 {
                if guard.conflicts(
                    pool.is_train(),
                    &[&instruction, &single_user_turn, user_1],
                    &[&baseline_frasm, &target_frasm],
                    &[],
                ) {
                    return false;
                }
            } else if guard.conflicts(
                pool.is_train(),
                &[&instruction, &single_user_turn],
                &[&baseline_frasm, &target_frasm],
                &[],
            ) {
                return false;
            }

            let (base_frames, _, _) = compile_checked(&baseline_frasm);
            let (tgt_frames, _, tgt_protos) = compile_checked(&target_frasm);
            let base_bytes: usize = base_frames.iter().map(|f| f.data.len()).sum();
            let tgt_bytes: usize = tgt_frames.iter().map(|f| f.data.len()).sum();
            let unique_keywords: BTreeSet<String> = tgt_protos
                .iter()
                .map(|p| protocol_meta(*p).keyword.to_string())
                .collect();

            let messages = if let Some(user_1) = multiturn_user_1 {
                guard.record(
                    pool.is_train(),
                    &[&instruction, &single_user_turn, &user_1],
                    &[&baseline_frasm, &target_frasm],
                    &[],
                );
                build_sft_multiturn_chat_messages(
                    SYS_EDIT_REFACTOR,
                    user_1,
                    format!("```frameassembly\n{baseline_frasm}\n```"),
                    instruction.clone(),
                    format!("```frameassembly\n{target_frasm}\n```"),
                )
            } else {
                guard.record(
                    pool.is_train(),
                    &[&instruction, &single_user_turn],
                    &[&baseline_frasm, &target_frasm],
                    &[],
                );
                build_sft_chat_messages(
                    SYS_EDIT_REFACTOR,
                    single_user_turn,
                    format!("```frameassembly\n{target_frasm}\n```"),
                )
            };

            seen_targets.insert(target_frasm.clone());
            target_vec.push(EditRefactorRecord {
                id: format!("{prefix}_{:05}", target_vec.len() + 1),
                split: pool.split_name().to_string(),
                edit_type,
                instruction,
                baseline_frasm,
                target_frasm,
                protocols: unique_keywords.into_iter().collect(),
                baseline_packet_count: base_frames.len(),
                target_packet_count: tgt_frames.len(),
                packet_delta: tgt_frames.len() as i64 - base_frames.len() as i64,
                baseline_wire_bytes: base_bytes,
                target_wire_bytes: tgt_bytes,
                wire_byte_delta: tgt_bytes as i64 - base_bytes as i64,
                messages,
            });
            true
        };

        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                inserted = push_edit(meta, schema, sequence, index + tries, dest, guard);
            }
        }

        let mut cursor = 0usize;
        let v4_start = if pool.is_train() {
            5_500usize
        } else {
            2_000usize
        };
        while dest.len() < v4_start {
            sequence += 1;
            let meta = &ALL_PROTOCOLS[cursor % ALL_PROTOCOLS.len()];
            cursor += 1;
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let _ = push_edit(meta, schema, sequence, sequence, dest, guard);
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        drop(push_edit);

        let mut v4_idx = 0usize;
        while dest.len() < target_count {
            sequence += 1;
            let sample = build_v4_edit_example(pool, rng, sequence, v4_idx);
            v4_idx += 1;
            if seen_targets.contains(&sample.target_frasm) {
                continue;
            }
            let single_user_turn = format!(
                "{}\n\nBaseline .frasm:\n```frameassembly\n{}\n```",
                sample.instruction, sample.baseline_frasm
            );
            if guard.conflicts(
                pool.is_train(),
                &[&sample.instruction, &single_user_turn],
                &[&sample.baseline_frasm, &sample.target_frasm],
                &[],
            ) {
                continue;
            }
            let (base_frames, _, _) = compile_checked(&sample.baseline_frasm);
            let (tgt_frames, _, tgt_protos) = compile_checked(&sample.target_frasm);
            let base_bytes: usize = base_frames.iter().map(|f| f.data.len()).sum();
            let tgt_bytes: usize = tgt_frames.iter().map(|f| f.data.len()).sum();
            let unique_keywords: BTreeSet<String> = tgt_protos
                .iter()
                .map(|p| protocol_meta(*p).keyword.to_string())
                .collect();
            guard.record(
                pool.is_train(),
                &[&sample.instruction, &single_user_turn],
                &[&sample.baseline_frasm, &sample.target_frasm],
                &[],
            );
            let messages = build_sft_chat_messages(
                SYS_EDIT_REFACTOR,
                single_user_turn,
                format!("```frameassembly\n{}\n```", sample.target_frasm),
            );
            seen_targets.insert(sample.target_frasm.clone());
            dest.push(EditRefactorRecord {
                id: format!("{prefix}_{:05}", dest.len() + 1),
                split: pool.split_name().to_string(),
                edit_type: sample.edit_type,
                instruction: sample.instruction,
                baseline_frasm: sample.baseline_frasm,
                target_frasm: sample.target_frasm,
                protocols: unique_keywords.into_iter().collect(),
                baseline_packet_count: base_frames.len(),
                target_packet_count: tgt_frames.len(),
                packet_delta: tgt_frames.len() as i64 - base_frames.len() as i64,
                baseline_wire_bytes: base_bytes,
                target_wire_bytes: tgt_bytes,
                wire_byte_delta: tgt_bytes as i64 - base_bytes as i64,
                messages,
            });
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records)
}

/// Generates Dataset 5 (`wire_hex_to_frasm_and_summary`: `5,000` train / `2,000` test).
fn generate_wire_hex(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (Vec<WireHexRecord>, Vec<WireHexRecord>) {
    let mut train_records = Vec::with_capacity(WIRE_HEX_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(WIRE_HEX_TEST_COUNT);
    let mut seen_hex = HashSet::with_capacity(WIRE_HEX_TRAIN_COUNT + WIRE_HEX_TEST_COUNT);

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            WIRE_HEX_TRAIN_COUNT,
            &mut train_records,
            "hex_train",
            460_000usize,
        ),
        (
            SplitPool::Test,
            WIRE_HEX_TEST_COUNT,
            &mut test_records,
            "hex_test",
            520_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        let mut push_hex = |meta: &ProtocolMeta,
                            schema: &ProtocolSchema,
                            seq: usize,
                            style_hint: usize,
                            target_vec: &mut Vec<WireHexRecord>,
                            allow_dup: bool,
                            guard: &mut LeakageGuard|
         -> bool {
            let (_, sample_frasm) =
                build_single_protocol_example(meta, schema, pool, rng, seq, Some(style_hint % 6));
            let Some((compiled_frames, host_mappings, emitted_protocols)) =
                try_compile(&sample_frasm)
            else {
                return false;
            };
            let frame = &compiled_frames[0];
            let wire_bytes = frame.data.len();
            let (frame_hex, frame_hex_truncated) =
                encode_hex_capped(&frame.data, MAX_WIRE_FRAME_HEX_CHARS);
            if !allow_dup && seen_hex.contains(&frame_hex) {
                return false;
            }
            let linktype_name = if frame.linktype == LINKTYPE_LINUX_SLL2 {
                "LINUX_SLL2"
            } else {
                "Ethernet"
            };
            let prefix_len = frame_hex.len().min(32);
            let hex_head = &frame_hex[..prefix_len];
            let instruction = match seq % 10 {
                0 => format!(
                    "Decode this {wire_bytes}-byte {linktype_name} frame (starting {hex_head}) into canonical FrameAssembly (.frasm) and a structured summary."
                ),
                1 => format!(
                    "tshark -x hex dump triage: reverse this {wire_bytes}-byte {linktype_name} frame ({hex_head}...) into valid .frasm plus endpoint/protocol summary."
                ),
                2 => format!(
                    "Wireshark hex pane decode: convert this {wire_bytes}-byte {linktype_name} packet ({hex_head}...) to canonical .frasm and dissector summary."
                ),
                3 => format!(
                    "SOC packet-header inspection: decompile this {wire_bytes}-byte {linktype_name} wire hex ({hex_head}...) into .frasm and structured summary fields."
                ),
                4 => format!(
                    "Rootless hex dissector request: parse {wire_bytes} bytes of {linktype_name} frame hex ({hex_head}...) into .frasm code and summary."
                ),
                5 => format!(
                    "Capture frame audit: translate this {wire_bytes}-byte {linktype_name} hex payload ({hex_head}...) into .frasm and one-line protocol summary."
                ),
                6 => format!(
                    "NDR raw-frame triage: dissect this {wire_bytes}-byte {linktype_name} wire capture ({hex_head}...) into compilable .frasm and summary lines."
                ),
                7 => format!(
                    "TAC hex dump repro: turn {wire_bytes} bytes of {linktype_name} hex ({hex_head}...) into canonical `reverse` .frasm and FrameSummary."
                ),
                8 => format!(
                    "Offline packet-bytes decode: reconstruct valid .frasm and protocol summary from this {wire_bytes}-byte {linktype_name} hex dump ({hex_head}...)."
                ),
                _ => format!(
                    "Firewall log hex payload decode: map this {wire_bytes}-byte {linktype_name} packet ({hex_head}...) to .frasm code and endpoint summary."
                ),
            };
            let single_slice = &compiled_frames[..1];
            let pcapng_bytes = serialize_compiled_pcapng(single_slice, &host_mappings);
            let Ok(reverse_output) = reverse_pcap_bytes(&pcapng_bytes) else {
                return false;
            };
            if !frasm_has_only_allowed_ips(&reverse_output.frasm)
                || try_compile(&reverse_output.frasm).is_none()
            {
                return false;
            }
            let user_turn = format!(
                "{instruction}\nLinktype: {} ({wire_bytes} wire bytes, truncated={frame_hex_truncated})\nFrame hex:\n{frame_hex}",
                frame.linktype
            );
            if guard.conflicts(
                pool.is_train(),
                &[&instruction, &user_turn],
                &[&reverse_output.frasm],
                &[&frame_hex],
            ) {
                return false;
            }
            let frame_summary = inspect_frame_with_linktype(&frame.data, frame.linktype);
            assert!(
                !frame_summary.endpoints.is_empty() && !frame_summary.protocol.is_empty(),
                "empty FrameSummary for {}",
                meta.keyword
            );
            let summary_text = if frame_summary.summary.is_empty() {
                frame_summary.protocol.clone()
            } else {
                frame_summary.summary.clone()
            };
            let assistant_turn = format!(
                "Endpoints: {}\nProtocol: {}\nSummary: {summary_text}\n```frameassembly\n{}\n```",
                frame_summary.endpoints, frame_summary.protocol, reverse_output.frasm
            );
            let messages = build_sft_chat_messages(SYS_WIRE_HEX, user_turn.clone(), assistant_turn);
            let unique_keywords: BTreeSet<String> = emitted_protocols
                .iter()
                .take(1)
                .map(|p| protocol_meta(*p).keyword.to_string())
                .collect();

            seen_hex.insert(frame_hex.clone());
            guard.record(
                pool.is_train(),
                &[&instruction, &user_turn],
                &[&reverse_output.frasm],
                &[&frame_hex],
            );
            target_vec.push(WireHexRecord {
                id: format!("{prefix}_{:05}", target_vec.len() + 1),
                split: pool.split_name().to_string(),
                instruction,
                linktype: frame.linktype,
                wire_bytes,
                frame_hex_truncated,
                frame_hex,
                decompiled_frasm: reverse_output.frasm,
                frame_summary: FrameSummary {
                    endpoints: frame_summary.endpoints,
                    protocol: frame_summary.protocol,
                    summary: summary_text,
                },
                protocols: unique_keywords.into_iter().collect(),
                messages,
            });
            true
        };

        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                let style_hint = if tries >= 5 { 0 } else { index + tries };
                inserted = push_hex(meta, schema, sequence, style_hint, dest, tries >= 12, guard);
            }
        }

        let mut cursor = 0usize;
        while dest.len() < target_count {
            sequence += 1;
            let meta = &ALL_PROTOCOLS[cursor % ALL_PROTOCOLS.len()];
            cursor += 1;
            let schema = schemas
                .get(meta.keyword)
                .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", meta.keyword));
            let _ = push_hex(meta, schema, sequence, sequence, dest, false, guard);
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records)
}

/// Generates Dataset 6 (`eval_benchmark`: `2,000` held-out multi-task records).
fn generate_eval_benchmark(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> Vec<EvalBenchmarkRecord> {
    let options = ConfidentialOptions {
        key: DETERMINISTIC_REDACTION_KEY,
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };
    let mut records = Vec::with_capacity(EVAL_BENCHMARK_COUNT);
    let mut seen_ref = HashSet::with_capacity(EVAL_BENCHMARK_COUNT);
    let mut sequence = 600_000usize;

    let mut build_eval_task = |meta: Option<&ProtocolMeta>,
                               family_idx: usize,
                               seq: usize|
     -> (String, String, String, String, String) {
        let difficulty = match meta {
            Some(m) => match m.layer {
                OsiLayer::L2 | OsiLayer::L4 => "easy",
                OsiLayer::L3 => "medium",
                OsiLayer::L7
                    if matches!(
                        m.transport,
                        TransportClass::L7Sctp | TransportClass::L7DualTcpUdp
                    ) =>
                {
                    "hard"
                }
                OsiLayer::L7 => "medium",
            },
            None if seq.is_multiple_of(3) => "hard",
            None => "medium",
        };
        match family_idx % 5 {
            0 => {
                let (cat, prompt, frasm) = match meta {
                    Some(m) => {
                        let schema = schemas.get(m.keyword).unwrap_or_else(|| {
                            panic!("missing ProtocolSchema for '{}'", m.keyword)
                        });
                        let (sample_prompt, sample_frasm) = build_single_protocol_example(
                            m,
                            schema,
                            SplitPool::Eval,
                            rng,
                            seq,
                            Some(seq % 12),
                        );
                        (
                            format!("single_protocol_{}", m.layer.as_str().to_ascii_lowercase()),
                            sample_prompt,
                            sample_frasm,
                        )
                    }
                    None => build_multi_protocol_example(SplitPool::Eval, rng, seq),
                };
                (
                    "text_to_frasm".to_string(),
                    cat,
                    difficulty.to_string(),
                    prompt,
                    frasm,
                )
            }
            1 => {
                let (base_p, src) = match meta {
                    Some(m) => {
                        let schema = schemas.get(m.keyword).unwrap_or_else(|| {
                            panic!("missing ProtocolSchema for '{}'", m.keyword)
                        });
                        let (sample_prompt, sample_frasm) = build_single_protocol_example(
                            m,
                            schema,
                            SplitPool::Eval,
                            rng,
                            seq,
                            Some(seq % 6),
                        );
                        (sample_prompt, sample_frasm)
                    }
                    None => build_sensitive_capture_source(SplitPool::Eval, rng, seq),
                };
                let (frames, hosts, protos) = compile_checked(&src);
                let pcapng = serialize_compiled_pcapng(&frames, &hosts);
                let rev = reverse_pcap_bytes(&pcapng)
                    .unwrap_or_else(|e| panic!("eval reverse_pcap_bytes failed: {e}"));
                let redacted = apply_confidential_redaction(&rev.frasm, &options)
                    .unwrap_or_else(|e| panic!("eval redact failed: {e}"));
                let tuples: Vec<(Vec<u8>, u64, u32)> = frames
                    .iter()
                    .map(|f| (f.data.clone(), f.timestamp_ns, f.linktype))
                    .collect();
                let ladder = format_packet_ladder_with_linktypes(&tuples, &protos);
                let prompt = format!(
                    "Decompile and redact this held-out capture across all five confidentiality categories.\nContext: {base_p}\nPacket ladder:\n{ladder}"
                );
                (
                    "pcap_decompile_and_redact".to_string(),
                    "eval_decompile_redact".to_string(),
                    difficulty.to_string(),
                    prompt,
                    redacted,
                )
            }
            2 => {
                let (cat, chosen, rejected, task_prompt) = match meta {
                    Some(m) => {
                        let schema = schemas.get(m.keyword).unwrap_or_else(|| {
                            panic!("missing ProtocolSchema for '{}'", m.keyword)
                        });
                        let (_, sample_frasm) = build_single_protocol_example(
                            m,
                            schema,
                            SplitPool::Eval,
                            rng,
                            seq,
                            Some(seq % 12),
                        );
                        let mut found = None;
                        for offset in 0..10usize {
                            let (ec, r, tp) =
                                mutate_for_dpo(m, schema, &sample_frasm, seq + offset);
                            if frasm_has_only_allowed_ips(&r)
                                && parse_program(&r)
                                    .and_then(|p| validate_semantics(&p, &r))
                                    .is_err()
                            {
                                found = Some((ec, sample_frasm.clone(), r, tp));
                                break;
                            }
                        }
                        found.unwrap_or_else(|| {
                            let (ec, r, tp) = mutate_for_dpo(m, schema, &sample_frasm, 5);
                            (ec, sample_frasm, r, tp)
                        })
                    }
                    None => build_dpo_pair(SplitPool::Eval, schemas, rng, seq),
                };
                let err_text = parse_program(&rejected)
                    .and_then(|p| validate_semantics(&p, &rejected))
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "syntax error".to_string());
                let prompt = format!(
                    "{task_prompt}\n\nFailing .frasm:\n{rejected}\n\nCompiler error:\n{err_text}"
                );
                (
                    "compiler_dpo_repair".to_string(),
                    format!("eval_repair_{cat}"),
                    difficulty.to_string(),
                    prompt,
                    chosen,
                )
            }
            3 => {
                let target_meta = meta.unwrap_or(&ALL_PROTOCOLS[seq % ALL_PROTOCOLS.len()]);
                let schema = schemas.get(target_meta.keyword).unwrap_or_else(|| {
                    panic!("missing ProtocolSchema for '{}'", target_meta.keyword)
                });
                let EditPairSample {
                    edit_type,
                    instruction: edit_instr,
                    baseline_frasm: baseline,
                    target_frasm: target,
                } = build_edit_pair(target_meta, schema, SplitPool::Eval, rng, seq, seq);
                let prompt = format!("{edit_instr}\n\nBaseline .frasm:\n{baseline}");
                (
                    "frasm_edit_and_refactor".to_string(),
                    format!("eval_edit_{edit_type}"),
                    difficulty.to_string(),
                    prompt,
                    target,
                )
            }
            _ => {
                let target_meta = meta.unwrap_or(&ALL_PROTOCOLS[seq % ALL_PROTOCOLS.len()]);
                let schema = schemas.get(target_meta.keyword).unwrap_or_else(|| {
                    panic!("missing ProtocolSchema for '{}'", target_meta.keyword)
                });
                let (_, sample_frasm) = build_single_protocol_example(
                    target_meta,
                    schema,
                    SplitPool::Eval,
                    rng,
                    seq,
                    Some(seq % 6),
                );
                let (frames, hosts, _) = compile_checked(&sample_frasm);
                let frame = &frames[0];
                let (hex, _) = encode_hex_capped(&frame.data, MAX_WIRE_FRAME_HEX_CHARS);
                let pcapng = serialize_compiled_pcapng(&frames[..1], &hosts);
                let rev = reverse_pcap_bytes(&pcapng)
                    .unwrap_or_else(|e| panic!("eval hex reverse_pcap_bytes failed: {e}"));
                let lt_name = if frame.linktype == LINKTYPE_LINUX_SLL2 {
                    "LINUX_SLL2"
                } else {
                    "Ethernet"
                };
                let prompt = format!(
                    "Decode this {}-byte {lt_name} wire frame hex into canonical .frasm:\n{hex}",
                    frame.data.len()
                );
                (
                    "wire_hex_to_frasm_and_summary".to_string(),
                    "eval_wire_hex".to_string(),
                    difficulty.to_string(),
                    prompt,
                    rev.frasm,
                )
            }
        }
    };

    for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let mut inserted = false;
        let mut tries = 0usize;
        while !inserted {
            sequence += 1;
            tries += 1;
            assert!(
                tries <= MAX_STRATIFY_TRIES,
                "eval_benchmark stratification stuck on `{}`",
                meta.keyword
            );
            let effective_family = if tries <= 2 {
                index
            } else {
                [0, 2, 3][tries % 3]
            };
            let (family, category, difficulty, prompt, reference_frasm) =
                build_eval_task(Some(meta), effective_family, sequence);
            if seen_ref.contains(&reference_frasm) && tries < 10 {
                continue;
            }
            if family != "pcap_decompile_and_redact"
                && category != "eval_edit_confidentiality_scrub"
                && !frasm_has_only_allowed_ips(&reference_frasm)
            {
                continue;
            }
            let Some((frames, _, protos)) = try_compile(&reference_frasm) else {
                continue;
            };
            let artifact = artifact_from_frames(&frames, &protos);
            if guard.conflicts(
                false,
                &[&prompt],
                &[&reference_frasm],
                &[&artifact.first_frame_hex],
            ) {
                continue;
            }
            if !artifact.protocols.iter().any(|p| p == meta.keyword) {
                continue;
            }
            seen_ref.insert(reference_frasm.clone());
            guard.record(
                false,
                &[&prompt],
                &[&reference_frasm],
                &[&artifact.first_frame_hex],
            );
            records.push(EvalBenchmarkRecord {
                id: format!("eval_{:04}", records.len() + 1),
                task_family: family,
                category,
                difficulty,
                prompt,
                expected_protocols: artifact.protocols,
                min_packets: artifact.packet_count,
                reference_frasm,
                reference_packet_ladder: artifact.packet_ladder,
            });
            inserted = true;
        }
    }

    while records.len() < EVAL_BENCHMARK_COUNT {
        sequence += 1;
        let (family, category, difficulty, prompt, reference_frasm) =
            build_eval_task(None, records.len(), sequence);
        if seen_ref.contains(&reference_frasm) {
            continue;
        }
        if family != "pcap_decompile_and_redact"
            && category != "eval_edit_confidentiality_scrub"
            && !frasm_has_only_allowed_ips(&reference_frasm)
        {
            continue;
        }
        let Some((frames, _, protos)) = try_compile(&reference_frasm) else {
            continue;
        };
        let artifact = artifact_from_frames(&frames, &protos);
        if guard.conflicts(
            false,
            &[&prompt],
            &[&reference_frasm],
            &[&artifact.first_frame_hex],
        ) {
            continue;
        }
        seen_ref.insert(reference_frasm.clone());
        guard.record(
            false,
            &[&prompt],
            &[&reference_frasm],
            &[&artifact.first_frame_hex],
        );
        records.push(EvalBenchmarkRecord {
            id: format!("eval_{:04}", records.len() + 1),
            task_family: family,
            category,
            difficulty,
            prompt,
            expected_protocols: artifact.protocols,
            min_packets: artifact.packet_count,
            reference_frasm,
            reference_packet_ladder: artifact.packet_ladder,
        });
    }
    eprintln!("generated eval_test: {}", records.len());
    records
}

/// Intermediate compiler-verified RLVR task candidate before split deduplication and ID assignment.
struct RlvrCandidate {
    /// Functional RLVR task family bucket.
    task_family: String,
    /// Difficulty rating (`easy`, `medium`, or `hard`).
    difficulty: String,
    /// User-turn ChatML prompt specifying all verifiable constraints.
    user_prompt: String,
    /// Compiler-verified reference `.frasm` program.
    reference_frasm: String,
    /// Sorted unique lowercase protocol keywords emitted by `reference_frasm`.
    expected_protocols: Vec<String>,
    /// Required lowercase modifier/wrapper keywords present in `reference_frasm`.
    required_modifiers: Vec<String>,
    /// Sorted unique PCAPNG linktypes emitted across compiled frames (`1` and/or `276`).
    expected_linktypes: Vec<u16>,
    /// Exact frame count emitted by `reference_frasm`.
    exact_packet_count: usize,
    /// Minimum total wire byte threshold required across compiled frames.
    min_wire_bytes: usize,
    /// Capped lowercase hex of the first compiled frame (`<= 512` hex chars).
    reference_first_frame_hex: String,
}

/// Builds a single compiler-verified [`RlvrCandidate`] for `rlvr_verifiable_tasks`.
fn build_rlvr_candidate(
    meta: Option<&ProtocolMeta>,
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    mode_hint: usize,
) -> Option<RlvrCandidate> {
    let wait_ms = 2 + (sequence % 24);
    let (task_family, base_desc, candidate_frasm) = if let Some(m) = meta {
        let schema = schemas
            .get(m.keyword)
            .unwrap_or_else(|| panic!("missing ProtocolSchema for '{}'", m.keyword));
        let (host_a, host_b) = *rng.choose(pool.host_pairs());
        let mctp = is_mctp_protocol(m.protocol);
        let transport_override = if !mctp && mode_hint % 5 == 2 {
            choose_transport_override(m, rng, true)
        } else {
            None
        };
        let needs_ip = m.requires_ip() || transport_override.is_some();
        let use_ipv6 = if !needs_ip || prefers_ipv4_only(m) {
            false
        } else if m.is_ipv6_only() {
            true
        } else {
            mode_hint % 4 == 1
        };
        let (mac_a, mac_b) = next_mac_pair(pool, sequence);
        let (host_def_a, host_def_b, ep_desc) = if !needs_ip {
            (
                format_host_block(host_a, None, Some(&mac_a)),
                format_host_block(host_b, None, Some(&mac_b)),
                format!("{host_a} (mac {mac_a}) and {host_b} (mac {mac_b})"),
            )
        } else if use_ipv6 {
            let (ip_a, ip_b) = next_ipv6_pair(pool, sequence);
            (
                format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
                format_host_block(host_b, Some(&ip_b), Some(&mac_b)),
                format!("{host_a} (ip {ip_a}, mac {mac_a}) and {host_b} (ip {ip_b}, mac {mac_b})"),
            )
        } else {
            let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
            (
                format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
                format_host_block(host_b, Some(&ip_b), Some(&mac_b)),
                format!("{host_a} (ip {ip_a}, mac {mac_a}) and {host_b} (ip {ip_b}, mac {mac_b})"),
            )
        };
        let (proto_mods, detail_desc) = protocol_modifier_variant(m, schema, pool, rng, sequence);
        let mut mod_parts = Vec::new();
        if !proto_mods.is_empty() {
            mod_parts.push(proto_mods.clone());
        }

        if mctp {
            let comment = *rng.choose(SAMPLE_COMMENTS);
            mod_parts.push(format!("comment \"{comment} #{sequence}\""));
            mod_parts.push(format!("wait {wait_ms}ms"));
            let suffix = format!(" {}", mod_parts.join(" "));
            let frasm = if mode_hint.is_multiple_of(2) {
                let repeats = 2 + (sequence % 3);
                let flow_name = format!("mctp_{}_{}", m.keyword, sequence % 89);
                format!(
                    "{host_def_a}\n{host_def_b}\nflow {flow_name}(a, b) {{\n    a -> b {}{suffix}\n}}\ncapture {{\n    copies {repeats} {{\n        {flow_name}({host_a}, {host_b})\n    }}\n}}",
                    m.keyword
                )
            } else {
                format!(
                    "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
                    m.keyword
                )
            };
            (
                "mctp_multi_linktype".to_string(),
                format!("{detail_desc} over LINUX_SLL2 between {ep_desc}"),
                frasm,
            )
        } else if let Some(tp_name) = transport_override {
            mod_parts.push(format!("transport {tp_name}"));
            mod_parts.push(format!("wait {wait_ms}ms"));
            let suffix = format!(" {}", mod_parts.join(" "));
            let frasm = format!(
                "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
                m.keyword
            );
            (
                "stateful_transport_override".to_string(),
                format!("{detail_desc} with explicit carrier `{tp_name}` between {ep_desc}"),
                frasm,
            )
        } else if mode_hint % 5 == 1 && !matches!(m.keyword, "vlan" | "qinq" | "mpls") {
            let repeats = 2 + (sequence % 3);
            let flow_name = format!("wrap_{}_{}", m.keyword, sequence % 97);
            if sequence.is_multiple_of(3) {
                let vlan_id = 10 + (sequence % 3900);
                let pcp = sequence % 8;
                mod_parts.push(format!("vlan {vlan_id} pcp {pcp}"));
            } else if sequence % 3 == 1 {
                let outer = 100 + (sequence % 1400);
                let inner = 10 + (sequence % 800);
                mod_parts.push(format!("qinq {outer} innervlan {inner}"));
            } else {
                let label = 16 + (sequence % 50000);
                let exp = sequence % 8;
                mod_parts.push(format!("mpls {label} exp {exp}"));
            }
            mod_parts.push(format!("wait {wait_ms}ms"));
            let suffix = format!(" {}", mod_parts.join(" "));
            let loop_kw = if m.default_tcp
                || m.is_native_sctp()
                || matches!(m.protocol, Protocol::Tcp | Protocol::Sctp)
            {
                "iterations"
            } else {
                "copies"
            };
            let verb = if loop_kw == "iterations" {
                "repeated with iterations"
            } else {
                "cloned with copies"
            };
            let frasm = format!(
                "{host_def_a}\n{host_def_b}\nflow {flow_name}(a, b) {{\n    a -> b {}{suffix}\n}}\ncapture {{\n    {loop_kw} {repeats} {{\n        {flow_name}({host_a}, {host_b})\n    }}\n}}",
                m.keyword
            );
            (
                "multi_layer_wrapper_flow".to_string(),
                format!("encapsulated {detail_desc} flow {verb} {repeats}x between {ep_desc}"),
                frasm,
            )
        } else if mode_hint % 5 == 3 {
            let fault = if needs_ip && !use_ipv6 && sequence.is_multiple_of(3) {
                "badipchecksum"
            } else if matches!(m.layer, OsiLayer::L4 | OsiLayer::L7) && sequence % 3 == 1 {
                "badchecksum"
            } else {
                "badfcs"
            };
            if needs_ip {
                let dscp = 8 + (sequence % 40);
                let ttl = 32 + (sequence % 96);
                mod_parts.push(format!("dscp {dscp} ttl {ttl}"));
            }
            mod_parts.push(fault.to_string());
            mod_parts.push(format!("wait {wait_ms}ms"));
            let suffix = format!(" {}", mod_parts.join(" "));
            let frasm = format!(
                "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
                m.keyword
            );
            (
                "security_and_ot_scenario".to_string(),
                format!("IDS/QoS probe for {detail_desc} between {ep_desc}"),
                frasm,
            )
        } else {
            let comment = *rng.choose(SAMPLE_COMMENTS);
            mod_parts.push(format!("comment \"{comment} #{sequence}\""));
            mod_parts.push(format!("wait {wait_ms}ms"));
            let suffix = format!(" {}", mod_parts.join(" "));
            let frasm = format!(
                "{host_def_a}\n{host_def_b}\ncapture {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
                m.keyword
            );
            (
                "single_protocol_constraints".to_string(),
                format!("{detail_desc} ({}) between {ep_desc}", m.layer.as_str()),
                frasm,
            )
        }
    } else {
        let (cat, mp_prompt, mp_frasm) = build_multi_protocol_example(pool, rng, sequence);
        let fam = match cat.as_str() {
            "mctp_mixed_ethernet" | "mctp_full_bmc_management" | "multi_idb_mctp_spdm_ethernet" => {
                "mctp_multi_linktype"
            }
            "qos_qinq_mpls_tunnels"
            | "routing_control_plane"
            | "l2_campus_discovery"
            | "datacenter_evpn_vxlan_bgp" => "multi_layer_wrapper_flow",
            "tcp_http_lifecycle" | "voip_sip_rtp" => "stateful_transport_override",
            _ => "security_and_ot_scenario",
        };
        (fam.to_string(), mp_prompt, mp_frasm)
    };

    let final_frasm = if frasm_has_only_allowed_ips(&candidate_frasm)
        && try_compile(&candidate_frasm).is_some()
    {
        candidate_frasm
    } else {
        let m = meta?;
        let (host_a, host_b) = *rng.choose(pool.host_pairs());
        let (mac_a, mac_b) = next_mac_pair(pool, sequence);
        let hosts = if m.requires_ip() {
            let (ip_a, ip_b) = if m.is_ipv6_only() {
                next_ipv6_pair(pool, sequence)
            } else {
                next_ipv4_pair(pool, sequence)
            };
            format!(
                "{}\n{}",
                format_host_block(host_a, Some(&ip_a), Some(&mac_a)),
                format_host_block(host_b, Some(&ip_b), Some(&mac_b))
            )
        } else {
            format!(
                "{}\n{}",
                format_host_block(host_a, None, Some(&mac_a)),
                format_host_block(host_b, None, Some(&mac_b))
            )
        };
        let fallback = format!(
            "{hosts}\ncapture {{\n    {host_a} -> {host_b} {} wait {wait_ms}ms\n}}",
            m.keyword
        );
        if !frasm_has_only_allowed_ips(&fallback) || try_compile(&fallback).is_none() {
            return None;
        }
        fallback
    };

    let (compiled_frames, _, emitted_protocols) = compile_checked(&final_frasm);
    let expected_protocols: Vec<String> = emitted_protocols
        .iter()
        .map(|p| protocol_meta(*p).keyword.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if let Some(m) = meta
        && !expected_protocols.iter().any(|p| p == m.keyword)
    {
        return None;
    }

    let expected_linktypes: Vec<u16> = compiled_frames
        .iter()
        .map(|f| f.linktype as u16)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exact_packet_count = compiled_frames.len();
    let total_wire_bytes: usize = compiled_frames.iter().map(|f| f.data.len()).sum();
    let min_wire_bytes = ((total_wire_bytes * 85) / 100)
        .max(14)
        .min(total_wire_bytes);
    let (reference_first_frame_hex, _) =
        encode_hex_capped(&compiled_frames[0].data, MAX_FIRST_FRAME_HEX_CHARS);

    let structural_skip: BTreeSet<&str> = [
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
    ]
    .into_iter()
    .collect();
    let proto_set: BTreeSet<&str> = expected_protocols.iter().map(String::as_str).collect();
    let lexed = extract_lexed_keywords(&final_frasm);
    let required_modifiers: Vec<String> = lexed
        .into_iter()
        .filter(|kw| !structural_skip.contains(kw.as_str()) && !proto_set.contains(kw.as_str()))
        .take(6)
        .collect();
    if required_modifiers.is_empty() {
        return None;
    }

    let difficulty =
        if expected_linktypes.len() > 1 || expected_protocols.len() >= 3 || exact_packet_count >= 3
        {
            "hard".to_string()
        } else if required_modifiers.len() >= 3 || exact_packet_count == 2 {
            "medium".to_string()
        } else {
            "easy".to_string()
        };

    let protos_csv = expected_protocols.join(", ");
    let mods_csv = required_modifiers.join(", ");
    let lts_csv = expected_linktypes
        .iter()
        .map(|lt| {
            if *lt == 276 {
                "276 (LINUX_SLL2)".to_string()
            } else {
                "1 (Ethernet)".to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" + ");

    let user_prompt = match sequence % 10 {
        0 => format!(
            "RLVR synthesis task: write a valid strict-lowercase FrameAssembly (.frasm) program for {base_desc}.\nVerifiable constraints:\n- Protocols: [{protos_csv}]\n- Required modifiers/keywords: [{mods_csv}]\n- Expected linktypes: [{lts_csv}]\n- Exact packet count: {exact_packet_count} frame(s) (>= {min_wire_bytes} total wire bytes)\nReturn your solution inside a ```frameassembly ... ``` block."
        ),
        1 => format!(
            "Wireshark/tshark dissector fixture spec: synthesize {base_desc} in FrameAssembly (.frasm).\nMust emit exact packet count = {exact_packet_count} (>= {min_wire_bytes} wire bytes) over linktype [{lts_csv}], using protocol keyword(s) [{protos_csv}] and modifier/construct keyword(s) [{mods_csv}]. Wrap the program in a ```frameassembly ... ``` fenced block."
        ),
        2 => format!(
            "Suricata/Zeek QA capture task: craft a rootless .frasm trace implementing {base_desc}.\nCompiler reward checks: protocols=[{protos_csv}], required_modifiers=[{mods_csv}], linktypes=[{lts_csv}], exact_packet_count={exact_packet_count}, min_wire_bytes={min_wire_bytes}. Output only a ```frameassembly ... ``` code block."
        ),
        3 => format!(
            "TAC repro packet-code task (.frasm): reproduce {base_desc}.\nEnsure compilation emits exactly {exact_packet_count} frame(s) (>= {min_wire_bytes} wire bytes) on [{lts_csv}] containing protocol(s) [{protos_csv}] and required keyword(s) [{mods_csv}]. Enclose your code in ```frameassembly ... ```."
        ),
        4 => format!(
            "Offline CI packet test (.frasm): generate {base_desc}.\nRequired protocols: {protos_csv} | Required modifiers: {mods_csv} | Linktype(s): {lts_csv} | Frames: {exact_packet_count} | Min wire bytes: {min_wire_bytes}.\nProvide the complete program inside a ```frameassembly ... ``` block."
        ),
        5 => format!(
            "FrameAssembly v4.0.0 verifiable prompt — target scenario: {base_desc}.\nInclude protocol(s) [{protos_csv}] and modifier/wrapper keyword(s) [{mods_csv}] so `frameassembly` compiles exactly {exact_packet_count} packet(s) (>= {min_wire_bytes} B) with linktype [{lts_csv}]. Return a single ```frameassembly ... ``` block."
        ),
        6 => format!(
            "Protocol conformance capture request: author valid .frasm code for {base_desc}.\nConstraints checked by compiler: protocols [{protos_csv}], keywords [{mods_csv}], linktype [{lts_csv}], exact frames = {exact_packet_count}, total bytes >= {min_wire_bytes}. Emit inside ```frameassembly ... ```."
        ),
        7 => format!(
            "GRPO compiler-verified task (.frasm): build {base_desc}.\nGraded reward checks: protocols=[{protos_csv}], modifiers=[{mods_csv}], linktypes=[{lts_csv}], packets={exact_packet_count}, wire_bytes>={min_wire_bytes}, plus clean `frameassembly reverse` roundtrip. Output ```frameassembly ... ```."
        ),
        8 => format!(
            "Rootless tcpreplay/NDR fixture (.frasm): implement {base_desc}.\nTarget exact_packet_count={exact_packet_count} (>= {min_wire_bytes} B) over [{lts_csv}] with protocol(s) [{protos_csv}] and modifier/construct keyword(s) [{mods_csv}]. Return a ```frameassembly ... ``` block."
        ),
        _ => format!(
            "SOC / network lab .frasm specification: implement {base_desc}.\nMust compile cleanly to {exact_packet_count} packet(s) (>= {min_wire_bytes} wire bytes, linktype [{lts_csv}]) using [{protos_csv}] with [{mods_csv}]. Return a ```frameassembly ... ``` fenced block."
        ),
    };

    Some(RlvrCandidate {
        task_family,
        difficulty,
        user_prompt,
        reference_frasm: final_frasm,
        expected_protocols,
        required_modifiers,
        expected_linktypes,
        exact_packet_count,
        min_wire_bytes,
        reference_first_frame_hex,
    })
}

/// Synthesizes a deterministic v4.0.0 RLVR candidate (scoped `config {}`, `random {}`,
/// `iterations`, direct `a..b` ranges, exact-copy `copies`, `typing explicit`, `mac` alias, or
/// automatic prelude `tcphandshake`/`tcpreset`).
fn build_v4_rlvr_candidate(
    pool: SplitPool,
    rng: &mut DeterministicRng,
    sequence: usize,
    v4_idx: usize,
) -> Option<RlvrCandidate> {
    let (host_a, host_b) = match pool {
        SplitPool::Train => *rng.choose(TRAIN_HOST_PAIRS),
        SplitPool::Test => *rng.choose(TEST_HOST_PAIRS),
        SplitPool::Eval => *rng.choose(EVAL_HOST_PAIRS),
    };
    let (ip_a, ip_b) = next_ipv4_pair(pool, sequence);
    let (mac_a, mac_b) = next_mac_pair(pool, sequence);
    let port_lo = 49152 + (sequence % 9000);
    let port_hi = port_lo + 2;
    let seed = 3000u64 + (sequence as u64);
    let wait_ms = 1 + (sequence % 12);
    let subnet_octet = if pool.is_train() {
        10 + (sequence % 100)
    } else {
        120 + (sequence % 100)
    };
    let (task_family, desc, frasm) = match v4_idx % 6 {
        0 => (
            "multi_layer_wrapper_flow".to_string(),
            format!(
                "v4.0.0 TCP `iterations 2` burst with `config {{ random {{ seed {seed} }} mtu 1500 }}`"
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    mtu 1500\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    iterations 2 {{\n        {host_a} -> {host_b} tcp psh ack srcport {port_lo} dstport 8080 payload \"it{sequence}\" wait {wait_ms}ms\n    }}\n}}"
            ),
        ),
        1 => (
            "multi_layer_wrapper_flow".to_string(),
            format!(
                "v4.0.0 direct-range probe over `dstport {port_lo}..{port_hi}` (no `sweep {{}}`)"
            ),
            format!(
                "host {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    {host_a} -> {host_b} tcp syn srcport {port_lo} dstport {port_lo}..{port_hi} wait {wait_ms}ms\n}}"
            ),
        ),
        2 => (
            "single_protocol_constraints".to_string(),
            format!(
                "v4.0.0 exact-copy `copies 2` UDP keepalive with `config {{ random {{ seed {seed} }} }}`"
            ),
            format!(
                "config {{ random {{ seed {seed} }} }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    copies 2 {{\n        {host_a} -> {host_b} udp srcport {port_lo} dstport {port_hi} payload \"rp{sequence}\" wait {wait_ms}ms\n    }}\n}}"
            ),
        ),
        3 => (
            "stateful_transport_override".to_string(),
            format!(
                "v4.0.0 automatic prelude `tcphandshake`, standalone `wait 1h`, explicit `tcp` data frame, and `tcpreset` with `config {{ random {{ seed {seed} }} mtu 1500 }}` (#{sequence})"
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    mtu 1500\n}}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\ncapture {{\n    tcphandshake({host_a}, {host_b}, {port_lo}, 443)\n    wait 1h\n    {host_a} -> {host_b} tcp psh ack srcport {port_lo} dstport 443 payload \"r{sequence}\" wait {wait_ms}ms\n    tcpreset({host_a}, {host_b}, {port_lo}, 443)\n}}"
            ),
        ),
        4 => (
            "single_protocol_constraints".to_string(),
            format!("v4.0.0 `typing explicit` parameterized ICMP flow (#{sequence})"),
            format!(
                "config {{ typing explicit }}\nhost {host_a} {{ ipv4 {ip_a} mac {mac_a} }}\nhost {host_b} {{ ipv4 {ip_b} mac {mac_b} }}\nflow p{sequence}(host a, host b, int tval) {{\n    a -> b icmp echorequest ttl tval wait {wait_ms}ms\n}}\ncapture {{\n    p{sequence}({host_a}, {host_b}, 64)\n}}"
            ),
        ),
        _ => (
            "single_protocol_constraints".to_string(),
            format!(
                "v4.0.0 `ip random 10.{subnet_octet}.0.0/24` shared `mac` alias host pair with `defaults {{ ttl 48 srcport 49152 }}` (#{sequence})"
            ),
            format!(
                "config {{\n    random {{ seed {seed} }}\n    defaults {{ ttl 48 srcport 49152 }}\n}}\nhost {host_a} {{ ip random 10.{subnet_octet}.0.0/24 mac {mac_a} }}\nhost {host_b} {{ ip random 10.{subnet_octet}.0.0/24 mac {host_a} }}\ncapture {{\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n}}"
            ),
        ),
    };
    let (compiled_frames, _, emitted_protocols) = compile_checked(&frasm);
    let expected_protocols: Vec<String> = emitted_protocols
        .iter()
        .map(|p| protocol_meta(*p).keyword.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let expected_linktypes: Vec<u16> = compiled_frames
        .iter()
        .map(|f| f.linktype as u16)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exact_packet_count = compiled_frames.len();
    let total_wire_bytes: usize = compiled_frames.iter().map(|f| f.data.len()).sum();
    let min_wire_bytes = ((total_wire_bytes * 85) / 100)
        .max(14)
        .min(total_wire_bytes);
    let (reference_first_frame_hex, _) =
        encode_hex_capped(&compiled_frames[0].data, MAX_FIRST_FRAME_HEX_CHARS);
    let structural_skip: BTreeSet<&str> = [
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
    ]
    .into_iter()
    .collect();
    let proto_set: BTreeSet<&str> = expected_protocols.iter().map(String::as_str).collect();
    let required_modifiers: Vec<String> = extract_lexed_keywords(&frasm)
        .into_iter()
        .filter(|kw| {
            !structural_skip.contains(kw.as_str())
                && !proto_set.contains(kw.as_str())
                && kw != host_a
                && kw != host_b
        })
        .take(5)
        .collect();
    if required_modifiers.is_empty() {
        return None;
    }
    let protos_csv = expected_protocols.join(", ");
    let mods_csv = required_modifiers.join(", ");
    let user_prompt = format!(
        "FrameAssembly v4.0.0 verifiable task: build {desc}.\nConstraints: protocols=[{protos_csv}], required_modifiers=[{mods_csv}], linktypes=[1 (Ethernet)], exact_packet_count={exact_packet_count}, min_wire_bytes={min_wire_bytes}. Return a single ```frameassembly ... ``` block."
    );
    Some(RlvrCandidate {
        task_family,
        difficulty: "medium".to_string(),
        user_prompt,
        reference_frasm: frasm,
        expected_protocols,
        required_modifiers,
        expected_linktypes,
        exact_packet_count,
        min_wire_bytes,
        reference_first_frame_hex,
    })
}

/// Generates Dataset 6 (`rlvr_verifiable_tasks`: `5,500` train / `2,500` test).
fn generate_rlvr_verifiable_tasks(
    schemas: &BTreeMap<&'static str, ProtocolSchema>,
    rng: &mut DeterministicRng,
    guard: &mut LeakageGuard,
) -> (Vec<RlvrTaskRecord>, Vec<RlvrTaskRecord>) {
    let mut train_records = Vec::with_capacity(RLVR_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(RLVR_TEST_COUNT);
    let mut seen_frasm = HashSet::with_capacity(RLVR_TRAIN_COUNT + RLVR_TEST_COUNT);

    for (pool, target_count, dest, prefix, seq_base) in [
        (
            SplitPool::Train,
            RLVR_TRAIN_COUNT,
            &mut train_records,
            "rlvr_train",
            700_000usize,
        ),
        (
            SplitPool::Test,
            RLVR_TEST_COUNT,
            &mut test_records,
            "rlvr_test",
            780_000usize,
        ),
    ] {
        let mut sequence = seq_base;
        let mut try_push = |meta: Option<&ProtocolMeta>,
                            seq: usize,
                            mode_hint: usize,
                            target_vec: &mut Vec<RlvrTaskRecord>,
                            guard: &mut LeakageGuard|
         -> bool {
            let Some(RlvrCandidate {
                task_family,
                difficulty,
                user_prompt,
                reference_frasm,
                expected_protocols,
                required_modifiers,
                expected_linktypes,
                exact_packet_count,
                min_wire_bytes,
                reference_first_frame_hex,
            }) = build_rlvr_candidate(meta, schemas, pool, rng, seq, mode_hint)
            else {
                return false;
            };
            if seen_frasm.contains(&reference_frasm) {
                return false;
            }
            if guard.conflicts(
                pool.is_train(),
                &[&user_prompt],
                &[&reference_frasm],
                &[&reference_first_frame_hex],
            ) {
                return false;
            }

            let prompt = vec![
                ChatMessage {
                    role: "system",
                    content: SYS_RLVR.to_string(),
                },
                ChatMessage {
                    role: "user",
                    content: user_prompt.clone(),
                },
            ];
            let completion = vec![ChatMessage {
                role: "assistant",
                content: format!("```frameassembly\n{reference_frasm}\n```"),
            }];

            seen_frasm.insert(reference_frasm.clone());
            guard.record(
                pool.is_train(),
                &[&user_prompt],
                &[&reference_frasm],
                &[&reference_first_frame_hex],
            );
            target_vec.push(RlvrTaskRecord {
                id: format!("{prefix}_{:05}", target_vec.len() + 1),
                split: pool.split_name().to_string(),
                task_family,
                difficulty,
                prompt,
                completion,
                expected_protocols,
                required_modifiers,
                expected_linktypes,
                exact_packet_count,
                min_wire_bytes,
                reference_frasm,
                reference_first_frame_hex,
            });
            true
        };

        for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
            let mut inserted = false;
            let mut tries = 0usize;
            while !inserted {
                sequence += 1;
                tries += 1;
                assert!(
                    tries <= MAX_STRATIFY_TRIES,
                    "{prefix} stratification stuck on `{}`",
                    meta.keyword
                );
                inserted = try_push(
                    Some(meta),
                    sequence,
                    index + tries + usize::from(!pool.is_train()) * 2,
                    dest,
                    guard,
                );
            }
        }

        let mut cursor = 0usize;
        let v4_start = if pool.is_train() {
            5_000usize
        } else {
            2_000usize
        };
        while dest.len() < v4_start {
            sequence += 1;
            if dest.len().is_multiple_of(5) {
                let _ = try_push(None, sequence, sequence, dest, guard);
            } else {
                let meta = &ALL_PROTOCOLS[cursor % ALL_PROTOCOLS.len()];
                cursor += 1;
                let _ = try_push(Some(meta), sequence, sequence, dest, guard);
            }
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        drop(try_push);

        let mut v4_idx = 0usize;
        while dest.len() < target_count {
            sequence += 1;
            let cur_v4_idx = v4_idx;
            v4_idx += 1;
            let Some(cand) = build_v4_rlvr_candidate(pool, rng, sequence, cur_v4_idx) else {
                continue;
            };
            if seen_frasm.contains(&cand.reference_frasm)
                || guard.conflicts(
                    pool.is_train(),
                    &[&cand.user_prompt],
                    &[&cand.reference_frasm],
                    &[&cand.reference_first_frame_hex],
                )
            {
                continue;
            }
            let prompt = vec![
                ChatMessage {
                    role: "system",
                    content: SYS_RLVR.to_string(),
                },
                ChatMessage {
                    role: "user",
                    content: cand.user_prompt.clone(),
                },
            ];
            let completion = vec![ChatMessage {
                role: "assistant",
                content: format!("```frameassembly\n{}\n```", cand.reference_frasm),
            }];
            seen_frasm.insert(cand.reference_frasm.clone());
            guard.record(
                pool.is_train(),
                &[&cand.user_prompt],
                &[&cand.reference_frasm],
                &[&cand.reference_first_frame_hex],
            );
            dest.push(RlvrTaskRecord {
                id: format!("{prefix}_{:05}", dest.len() + 1),
                split: pool.split_name().to_string(),
                task_family: cand.task_family,
                difficulty: cand.difficulty,
                prompt,
                completion,
                expected_protocols: cand.expected_protocols,
                required_modifiers: cand.required_modifiers,
                expected_linktypes: cand.expected_linktypes,
                exact_packet_count: cand.exact_packet_count,
                min_wire_bytes: cand.min_wire_bytes,
                reference_frasm: cand.reference_frasm,
                reference_first_frame_hex: cand.reference_first_frame_hex,
            });
            if dest.len().is_multiple_of(1_500) {
                eprintln!("  [{prefix}] {}/{}", dest.len(), target_count);
            }
        }
        eprintln!("generated {prefix}: {}", dest.len());
    }

    (train_records, test_records)
}

/// Writes `content` to `relative_path` under `datasets_root`, enforces `< 35 MiB`, and returns [`SplitMetrics`].
fn write_split_file(
    datasets_root: &Path,
    config_name: &str,
    split_name: &str,
    relative_path: &str,
    num_examples: usize,
    content: &str,
) -> SplitMetrics {
    let bytes = content.as_bytes();
    assert!(
        !bytes.contains(&0x00) && !bytes.contains(&0x0D),
        "raw NUL or CR byte detected in {relative_path}"
    );
    assert!(
        (bytes.len() as u64) < MAX_JSONL_BYTES,
        "{relative_path} exceeded 35 MiB ceiling ({} bytes)",
        bytes.len()
    );
    let full_path = datasets_root.join(relative_path);
    if let Some(parent) = full_path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("create split parent directory: {error}"));
    }
    fs::write(&full_path, bytes).unwrap_or_else(|error| panic!("write JSONL split file: {error}"));
    SplitMetrics {
        config_name: config_name.to_string(),
        split_name: split_name.to_string(),
        relative_path: relative_path.to_string(),
        num_examples,
        num_bytes: bytes.len() as u64,
        sha256: sha256_hex_lower(bytes),
    }
}

/// Serializes `text_to_frasm` records to JSONL format.
fn serialize_text_to_frasm_jsonl(records: &[TextToFrasmRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 900);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"instruction\":");
        push_json_string(&mut output, &record.instruction);
        output.push_str(",\"frasm\":");
        push_json_string(&mut output, &record.frasm);
        output.push_str(",\"osi_layer\":");
        push_json_string(&mut output, &record.artifact.osi_layer);
        output.push_str(",\"protocols\":");
        push_json_string_array(&mut output, &record.artifact.protocols);
        let _ = write!(
            output,
            ",\"packet_count\":{},\"wire_bytes\":{}",
            record.artifact.packet_count, record.artifact.wire_bytes
        );
        output.push_str(",\"packet_ladder\":");
        push_json_string(&mut output, &record.artifact.packet_ladder);
        output.push_str(",\"first_frame_hex\":");
        push_json_string(&mut output, &record.artifact.first_frame_hex);
        output.push_str(",\"messages\":");
        push_json_chat_messages(&mut output, &record.messages);
        output.push_str("}\n");
    }
    output
}

/// Serializes `pcap_decompile_and_redact` records to JSONL format.
fn serialize_decompile_jsonl(records: &[DecompileRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 2_200);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"instruction\":");
        push_json_string(&mut output, &record.instruction);
        output.push_str(",\"first_frame_hex\":");
        push_json_string(&mut output, &record.first_frame_hex);
        let _ = write!(output, ",\"packet_count\":{}", record.packet_count);
        output.push_str(",\"packet_ladder\":");
        push_json_string(&mut output, &record.packet_ladder);
        output.push_str(",\"reversed_frasm\":");
        push_json_string(&mut output, &record.reversed_frasm);
        let _ = write!(
            output,
            ",\"confidential_counts\":{{\"ip_count\":{},\"mac_and_l2_count\":{},\"names_and_ids_count\":{},\"credentials_count\":{},\"payloads_and_bodies_count\":{}}}",
            record.confidential_counts.ip_count,
            record.confidential_counts.mac_and_l2_count,
            record.confidential_counts.names_and_ids_count,
            record.confidential_counts.credentials_count,
            record.confidential_counts.payloads_and_bodies_count
        );
        output.push_str(",\"redacted_frasm\":");
        push_json_string(&mut output, &record.redacted_frasm);
        output.push_str(",\"protocols\":");
        push_json_string_array(&mut output, &record.protocols);
        output.push_str(",\"messages\":");
        push_json_chat_messages(&mut output, &record.messages);
        output.push_str("}\n");
    }
    output
}

/// Serializes `compiler_dpo_repair` records to JSONL format.
fn serialize_dpo_jsonl(records: &[DpoRepairRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_000);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"prompt\":");
        push_json_string(&mut output, &record.prompt);
        output.push_str(",\"chosen\":");
        push_json_string(&mut output, &record.chosen);
        output.push_str(",\"rejected\":");
        push_json_string(&mut output, &record.rejected);
        output.push_str(",\"error_category\":");
        push_json_string(&mut output, &record.error_category);
        output.push_str(",\"compiler_error\":");
        push_json_string(&mut output, &record.compiler_error);
        output.push_str(",\"compiler_help\":");
        push_json_string(&mut output, &record.compiler_help);
        output.push_str(",\"protocols\":");
        push_json_string_array(&mut output, &record.protocols);
        output.push_str("}\n");
    }
    output
}

/// Serializes `frasm_edit_and_refactor` records to JSONL format.
fn serialize_edit_jsonl(records: &[EditRefactorRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_100);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"edit_type\":");
        push_json_string(&mut output, &record.edit_type);
        output.push_str(",\"instruction\":");
        push_json_string(&mut output, &record.instruction);
        output.push_str(",\"baseline_frasm\":");
        push_json_string(&mut output, &record.baseline_frasm);
        output.push_str(",\"target_frasm\":");
        push_json_string(&mut output, &record.target_frasm);
        output.push_str(",\"protocols\":");
        push_json_string_array(&mut output, &record.protocols);
        let _ = write!(
            output,
            ",\"baseline_packet_count\":{},\"target_packet_count\":{},\"packet_delta\":{},\"baseline_wire_bytes\":{},\"target_wire_bytes\":{},\"wire_byte_delta\":{}",
            record.baseline_packet_count,
            record.target_packet_count,
            record.packet_delta,
            record.baseline_wire_bytes,
            record.target_wire_bytes,
            record.wire_byte_delta
        );
        output.push_str(",\"messages\":");
        push_json_chat_messages(&mut output, &record.messages);
        output.push_str("}\n");
    }
    output
}

/// Serializes `wire_hex_to_frasm_and_summary` records to JSONL format.
fn serialize_wire_hex_jsonl(records: &[WireHexRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_800);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"instruction\":");
        push_json_string(&mut output, &record.instruction);
        let _ = write!(
            output,
            ",\"linktype\":{},\"wire_bytes\":{},\"frame_hex_truncated\":{}",
            record.linktype, record.wire_bytes, record.frame_hex_truncated
        );
        output.push_str(",\"frame_hex\":");
        push_json_string(&mut output, &record.frame_hex);
        output.push_str(",\"decompiled_frasm\":");
        push_json_string(&mut output, &record.decompiled_frasm);
        output.push_str(",\"frame_summary\":{\"endpoints\":");
        push_json_string(&mut output, &record.frame_summary.endpoints);
        output.push_str(",\"protocol\":");
        push_json_string(&mut output, &record.frame_summary.protocol);
        output.push_str(",\"summary\":");
        push_json_string(&mut output, &record.frame_summary.summary);
        output.push_str("},\"protocols\":");
        push_json_string_array(&mut output, &record.protocols);
        output.push_str(",\"messages\":");
        push_json_chat_messages(&mut output, &record.messages);
        output.push_str("}\n");
    }
    output
}

/// Serializes `rlvr_verifiable_tasks` records to JSONL format.
fn serialize_rlvr_jsonl(records: &[RlvrTaskRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_500);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"split\":");
        push_json_string(&mut output, &record.split);
        output.push_str(",\"task_family\":");
        push_json_string(&mut output, &record.task_family);
        output.push_str(",\"difficulty\":");
        push_json_string(&mut output, &record.difficulty);
        output.push_str(",\"prompt\":");
        push_json_chat_messages(&mut output, &record.prompt);
        output.push_str(",\"completion\":");
        push_json_chat_messages(&mut output, &record.completion);
        output.push_str(",\"expected_protocols\":");
        push_json_string_array(&mut output, &record.expected_protocols);
        output.push_str(",\"required_modifiers\":");
        push_json_string_array(&mut output, &record.required_modifiers);
        output.push_str(",\"expected_linktypes\":");
        push_json_u16_array(&mut output, &record.expected_linktypes);
        let _ = write!(
            output,
            ",\"exact_packet_count\":{},\"min_wire_bytes\":{}",
            record.exact_packet_count, record.min_wire_bytes
        );
        output.push_str(",\"reference_frasm\":");
        push_json_string(&mut output, &record.reference_frasm);
        output.push_str(",\"reference_first_frame_hex\":");
        push_json_string(&mut output, &record.reference_first_frame_hex);
        output.push_str("}\n");
    }
    output
}

/// Serializes `eval_benchmark` records to JSONL format.
fn serialize_eval_jsonl(records: &[EvalBenchmarkRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_000);
    for record in records {
        output.push_str("{\"id\":");
        push_json_string(&mut output, &record.id);
        output.push_str(",\"task_family\":");
        push_json_string(&mut output, &record.task_family);
        output.push_str(",\"category\":");
        push_json_string(&mut output, &record.category);
        output.push_str(",\"difficulty\":");
        push_json_string(&mut output, &record.difficulty);
        output.push_str(",\"prompt\":");
        push_json_string(&mut output, &record.prompt);
        output.push_str(",\"expected_protocols\":");
        push_json_string_array(&mut output, &record.expected_protocols);
        let _ = write!(output, ",\"min_packets\":{}", record.min_packets);
        output.push_str(",\"reference_frasm\":");
        push_json_string(&mut output, &record.reference_frasm);
        output.push_str(",\"reference_packet_ladder\":");
        push_json_string(&mut output, &record.reference_packet_ladder);
        output.push_str("}\n");
    }
    output
}

/// Copies repository `LICENSE` and grammar files into the standalone `datasets/` upload root.
fn copy_static_assets(repo_root: &Path, datasets_root: &Path) {
    fs::create_dir_all(datasets_root.join("grammars"))
        .unwrap_or_else(|error| panic!("create datasets/grammars: {error}"));
    fs::copy(repo_root.join("LICENSE"), datasets_root.join("LICENSE"))
        .unwrap_or_else(|error| panic!("copy LICENSE into datasets/: {error}"));
    for grammar_file in ["grammar.ebnf", "frameassembly.gbnf", "frameassembly.lark"] {
        fs::copy(
            repo_root.join(grammar_file),
            datasets_root.join("grammars").join(grammar_file),
        )
        .unwrap_or_else(|error| panic!("failed to copy {grammar_file}: {error}"));
    }
}

/// Helper locating metrics for `(config_name, split_name)`.
fn find_metrics<'a>(
    metrics: &'a [SplitMetrics],
    config_name: &str,
    split_name: &str,
) -> &'a SplitMetrics {
    metrics
        .iter()
        .find(|entry| entry.config_name == config_name && entry.split_name == split_name)
        .unwrap_or_else(|| panic!("metrics entry present for {config_name}/{split_name}"))
}

/// Builds the MLCommons Croissant 1.0 JSON-LD manifest (`datasets/croissant.json`).
fn build_croissant_json(metrics: &[SplitMetrics]) -> String {
    let mut file_objects = String::new();
    for (index, entry) in metrics.iter().enumerate() {
        if index > 0 {
            file_objects.push_str(",\n");
        }
        let file_id = format!("{}_{}_file", entry.config_name, entry.split_name);
        let _ = write!(
            file_objects,
            "    {{\n      \"@type\": \"cr:FileObject\",\n      \"@id\": \"{file_id}\",\n      \"name\": \"{rel}\",\n      \"description\": \"JSONL split {split} for configuration {cfg}.\",\n      \"contentUrl\": \"{rel}\",\n      \"encodingFormat\": \"application/jsonlines\",\n      \"contentSize\": \"{bytes} B\",\n      \"sha256\": \"{sha}\"\n    }}",
            rel = entry.relative_path,
            split = entry.split_name,
            cfg = entry.config_name,
            bytes = entry.num_bytes,
            sha = entry.sha256
        );
    }

    let file_sets = [
        ("text_to_frasm", "text_to_frasm"),
        ("pcap_decompile_and_redact", "pcap_decompile_and_redact"),
        ("compiler_dpo_repair", "compiler_dpo_repair"),
        ("frasm_edit_and_refactor", "frasm_edit_and_refactor"),
        ("wire_hex_to_frasm_and_summary", "wire_hex_to_frasm_and_summary"),
        ("rlvr_verifiable_tasks", "rlvr_verifiable_tasks"),
    ]
    .iter()
    .map(|(cfg, dir)| {
        format!(
            "    {{\n      \"@type\": \"cr:FileSet\",\n      \"@id\": \"{cfg}_files\",\n      \"name\": \"{cfg}_files\",\n      \"description\": \"All train and test JSONL splits for the {cfg} configuration.\",\n      \"encodingFormat\": \"application/jsonlines\",\n      \"includes\": \"data/{dir}/*.jsonl\"\n    }}"
        )
    })
    .collect::<Vec<_>>()
    .join(",\n");

    format!(
        r#"{{
  "@context": {{
    "@language": "en",
    "@vocab": "https://schema.org/",
    "citeAs": "cr:citeAs",
    "column": "cr:column",
    "conformsTo": "dct:conformsTo",
    "cr": "http://mlcommons.org/croissant/",
    "rai": "http://mlcommons.org/croissant/RAI/",
    "data": {{ "@id": "cr:data", "@type": "@json" }},
    "dataType": {{ "@id": "cr:dataType", "@type": "@vocab" }},
    "dct": "http://purl.org/dc/terms/",
    "examples": {{ "@id": "cr:examples", "@type": "@json" }},
    "extract": "cr:extract",
    "field": "cr:field",
    "fileProperty": "cr:fileProperty",
    "fileObject": "cr:fileObject",
    "fileSet": "cr:fileSet",
    "format": "cr:format",
    "includes": "cr:includes",
    "isLiveDataset": "cr:isLiveDataset",
    "jsonPath": "cr:jsonPath",
    "key": "cr:key",
    "md5": "cr:md5",
    "parentField": "cr:parentField",
    "path": "cr:path",
    "recordSet": "cr:recordSet",
    "references": "cr:references",
    "regex": "cr:regex",
    "repeated": "cr:repeated",
    "replace": "cr:replace",
    "samplingRate": "cr:samplingRate",
    "sc": "https://schema.org/",
    "separator": "cr:separator",
    "source": "cr:source",
    "subField": "cr:subField",
    "transform": "cr:transform"
  }},
  "@type": "sc:Dataset",
  "conformsTo": "http://mlcommons.org/croissant/1.0",
  "name": "frameassembly-ai-dataset",
  "alternateName": "FrameAssembly AI Dataset",
  "description": "60,000 compiler-verified records across 7 configurations and 13 splits covering ChatML text-to-.frasm (incl. v4.0.0 capture, scoped config, random ranges, direct a..b ranges, iterations, copies, 15-type flows, mac aliases, and 16 automatic prelude flows), multi-linktype PCAPNG decompilation and five-category confidential redaction, expanded DPO compiler repair (incl. v4_structural_migration), .frasm editing/refactoring, bounded wire-hex decoding, RLVR (GRPOTrainer) verifiable tasks, and FrameAssembly-Eval across all 1,175 native L2-L7 protocols in FrameAssembly v{DATASET_VERSION}.",
  "version": "{DATASET_VERSION}",
  "datePublished": "{RELEASE_DATE}",
  "license": "https://opensource.org/licenses/MIT",
  "url": "https://huggingface.co/datasets/{HF_REPO_ID}",
  "sameAs": "https://frameassembly-lang.dev/",
  "creator": {{
    "@type": "Person",
    "name": "Steve Winschel"
  }},
  "rai:dataCollection": "Deterministically synthesized offline from a fixed 64-bit PRNG seed using the FrameAssembly v{DATASET_VERSION} Rust compiler, multi-linktype PCAPNG serializer, five-category confidentiality scanner/redactor, and reverse decompiler across all 1,175 native L2-L7 protocols using strictly RFC 1918, RFC 5737, and RFC 3849 private/documentation address ranges with zero live network captures or personal data.",
  "rai:dataUseCases": [
    "Supervised fine-tuning (SFTTrainer) via native ChatML messages",
    "Direct Preference Optimization (DPOTrainer) on real miette compiler diagnostics and help hints",
    "Reinforcement Learning with Verifiable Rewards (GRPOTrainer RLVR) with compiler-in-the-loop verification",
    "Multi-linktype PCAPNG decompilation, five-category confidentiality redaction, wire-hex dissection, and held-out LLM benchmarking"
  ],
  "rai:dataLimitations": "All network topologies, protocol payloads, hostnames, and credentials are deterministic synthetic constructs over private and documentation IP/MAC ranges; models trained solely on this dataset target offline rootless .frasm synthesis and capture redaction rather than statistical anomaly detection on live production traffic.",
  "keywords": [
    "frameassembly",
    "frasm",
    "pcap",
    "pcapng",
    "networking",
    "wireshark",
    "cybersecurity",
    "code-generation",
    "dpo",
    "rlvr",
    "grpo",
    "synthetic"
  ],
  "distribution": [
{file_objects},
{file_sets}
  ],
  "recordSet": [
    {{
      "@type": "cr:RecordSet",
      "@id": "text_to_frasm",
      "name": "text_to_frasm",
      "description": "Practitioner prompts paired with compiler-verified .frasm programs, packet ladders, capped first-frame hex, and native ChatML messages across all 1,175 protocols.",
      "field": [
        {{ "@type": "cr:Field", "@id": "text_to_frasm/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/instruction", "name": "instruction", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "instruction" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/frasm", "name": "frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/osi_layer", "name": "osi_layer", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "osi_layer" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "protocols" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/packet_count", "name": "packet_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "packet_count" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/wire_bytes", "name": "wire_bytes", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "wire_bytes" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/packet_ladder", "name": "packet_ladder", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "packet_ladder" }} }} }},
        {{ "@type": "cr:Field", "@id": "text_to_frasm/first_frame_hex", "name": "first_frame_hex", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "first_frame_hex" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "text_to_frasm/messages",
          "name": "messages",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "text_to_frasm/messages/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "jsonPath": "$.messages[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "text_to_frasm/messages/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "jsonPath": "$.messages[*].content" }} }} }}
          ]
        }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "pcap_decompile_and_redact",
      "name": "pcap_decompile_and_redact",
      "description": "Multi-linktype PCAPNG captures reversed into canonical .frasm, inventoried across five confidentiality categories, deterministically redacted, and formatted as ChatML messages.",
      "field": [
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/instruction", "name": "instruction", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "instruction" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/first_frame_hex", "name": "first_frame_hex", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "first_frame_hex" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/packet_count", "name": "packet_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "packet_count" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/packet_ladder", "name": "packet_ladder", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "packet_ladder" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/reversed_frasm", "name": "reversed_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "reversed_frasm" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "pcap_decompile_and_redact/confidential_counts",
          "name": "confidential_counts",
          "dataType": "sc:StructuredValue",
          "subField": [
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/confidential_counts/ip_count", "name": "ip_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.confidential_counts.ip_count" }} }} }},
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/confidential_counts/mac_and_l2_count", "name": "mac_and_l2_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.confidential_counts.mac_and_l2_count" }} }} }},
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/confidential_counts/names_and_ids_count", "name": "names_and_ids_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.confidential_counts.names_and_ids_count" }} }} }},
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/confidential_counts/credentials_count", "name": "credentials_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.confidential_counts.credentials_count" }} }} }},
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/confidential_counts/payloads_and_bodies_count", "name": "payloads_and_bodies_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.confidential_counts.payloads_and_bodies_count" }} }} }}
          ]
        }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/redacted_frasm", "name": "redacted_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "redacted_frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "protocols" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "pcap_decompile_and_redact/messages",
          "name": "messages",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/messages/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.messages[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/messages/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "jsonPath": "$.messages[*].content" }} }} }}
          ]
        }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "compiler_dpo_repair",
      "name": "compiler_dpo_repair",
      "description": "Preference pairs linking valid chosen .frasm programs to genuinely failing rejected .frasm snippets with compiler errors and non-empty miette help hints.",
      "field": [
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/prompt", "name": "prompt", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "prompt" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/chosen", "name": "chosen", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "chosen" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/rejected", "name": "rejected", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "rejected" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/error_category", "name": "error_category", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "error_category" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/compiler_error", "name": "compiler_error", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "compiler_error" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/compiler_help", "name": "compiler_help", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "compiler_help" }} }} }},
        {{ "@type": "cr:Field", "@id": "compiler_dpo_repair/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "compiler_dpo_repair_files" }}, "extract": {{ "column": "protocols" }} }} }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "frasm_edit_and_refactor",
      "name": "frasm_edit_and_refactor",
      "description": "Baseline .frasm programs paired with edit/refactoring instructions, verified target .frasm outputs, signed frame/byte deltas, and native ChatML messages.",
      "field": [
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/edit_type", "name": "edit_type", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "edit_type" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/instruction", "name": "instruction", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "instruction" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/baseline_frasm", "name": "baseline_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "baseline_frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/target_frasm", "name": "target_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "target_frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "protocols" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/baseline_packet_count", "name": "baseline_packet_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "baseline_packet_count" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/target_packet_count", "name": "target_packet_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "target_packet_count" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/packet_delta", "name": "packet_delta", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "packet_delta" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/baseline_wire_bytes", "name": "baseline_wire_bytes", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "baseline_wire_bytes" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/target_wire_bytes", "name": "target_wire_bytes", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "target_wire_bytes" }} }} }},
        {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/wire_byte_delta", "name": "wire_byte_delta", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "column": "wire_byte_delta" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "frasm_edit_and_refactor/messages",
          "name": "messages",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/messages/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "jsonPath": "$.messages[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "frasm_edit_and_refactor/messages/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "frasm_edit_and_refactor_files" }}, "extract": {{ "jsonPath": "$.messages[*].content" }} }} }}
          ]
        }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "wire_hex_to_frasm_and_summary",
      "name": "wire_hex_to_frasm_and_summary",
      "description": "Bounded raw frame hex decoded into canonical .frasm, structured FrameSummary (endpoints, protocol, summary), and ChatML messages.",
      "field": [
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/instruction", "name": "instruction", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "instruction" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/linktype", "name": "linktype", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "linktype" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/wire_bytes", "name": "wire_bytes", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "wire_bytes" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/frame_hex_truncated", "name": "frame_hex_truncated", "dataType": "sc:Boolean", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "frame_hex_truncated" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/frame_hex", "name": "frame_hex", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "frame_hex" }} }} }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/decompiled_frasm", "name": "decompiled_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "decompiled_frasm" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "wire_hex_to_frasm_and_summary/frame_summary",
          "name": "frame_summary",
          "dataType": "sc:StructuredValue",
          "subField": [
            {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/frame_summary/endpoints", "name": "endpoints", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "jsonPath": "$.frame_summary.endpoints" }} }} }},
            {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/frame_summary/protocol", "name": "protocol", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "jsonPath": "$.frame_summary.protocol" }} }} }},
            {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/frame_summary/summary", "name": "summary", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "jsonPath": "$.frame_summary.summary" }} }} }}
          ]
        }},
        {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "column": "protocols" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "wire_hex_to_frasm_and_summary/messages",
          "name": "messages",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/messages/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "jsonPath": "$.messages[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "wire_hex_to_frasm_and_summary/messages/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "wire_hex_to_frasm_and_summary_files" }}, "extract": {{ "jsonPath": "$.messages[*].content" }} }} }}
          ]
        }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "rlvr_verifiable_tasks",
      "name": "rlvr_verifiable_tasks",
      "description": "Conversational RLVR tasks for Hugging Face TRL GRPOTrainer pairing verifiable constraint prompts with reference completions and compiler reward kwargs across all 1,175 protocols.",
      "field": [
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/split", "name": "split", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "split" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/task_family", "name": "task_family", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "task_family" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/difficulty", "name": "difficulty", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "difficulty" }} }} }},
        {{
          "@type": "cr:Field",
          "@id": "rlvr_verifiable_tasks/prompt",
          "name": "prompt",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/prompt/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "jsonPath": "$.prompt[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/prompt/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "jsonPath": "$.prompt[*].content" }} }} }}
          ]
        }},
        {{
          "@type": "cr:Field",
          "@id": "rlvr_verifiable_tasks/completion",
          "name": "completion",
          "dataType": "sc:StructuredValue",
          "repeated": true,
          "subField": [
            {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/completion/role", "name": "role", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "jsonPath": "$.completion[*].role" }} }} }},
            {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/completion/content", "name": "content", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "jsonPath": "$.completion[*].content" }} }} }}
          ]
        }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/expected_protocols", "name": "expected_protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "expected_protocols" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/required_modifiers", "name": "required_modifiers", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "required_modifiers" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/expected_linktypes", "name": "expected_linktypes", "dataType": "sc:Integer", "repeated": true, "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "expected_linktypes" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/exact_packet_count", "name": "exact_packet_count", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "exact_packet_count" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/min_wire_bytes", "name": "min_wire_bytes", "dataType": "sc:Integer", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "min_wire_bytes" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/reference_frasm", "name": "reference_frasm", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "reference_frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "rlvr_verifiable_tasks/reference_first_frame_hex", "name": "reference_first_frame_hex", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "rlvr_verifiable_tasks_files" }}, "extract": {{ "column": "reference_first_frame_hex" }} }} }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "eval_benchmark",
      "name": "eval_benchmark",
      "description": "Held-out multi-task FrameAssembly-Eval benchmark spanning all five task families and all 1,175 native protocols.",
      "field": [
        {{ "@type": "cr:Field", "@id": "eval_benchmark/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "id" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/task_family", "name": "task_family", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "task_family" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/category", "name": "category", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "category" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/difficulty", "name": "difficulty", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "difficulty" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/prompt", "name": "prompt", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "prompt" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/expected_protocols", "name": "expected_protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "expected_protocols" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/min_packets", "name": "min_packets", "dataType": "sc:Integer", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "min_packets" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/reference_frasm", "name": "reference_frasm", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "reference_frasm" }} }} }},
        {{ "@type": "cr:Field", "@id": "eval_benchmark/reference_packet_ladder", "name": "reference_packet_ladder", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "reference_packet_ladder" }} }} }}
      ]
    }}
  ]
}}
"#,
    )
}

/// Builds the Kaggle dataset manifest (`datasets/dataset-metadata.json`).
fn build_kaggle_metadata() -> String {
    format!(
        r#"{{
  "title": "FrameAssembly AI Dataset",
  "subtitle": "60K verified .frasm, ChatML, PCAPNG, DPO, edit, hex, RLVR & eval rows",
  "id": "{KAGGLE_DATASET_ID}",
  "licenses": [
    {{
      "name": "MIT"
    }}
  ],
  "keywords": [
    "networking",
    "cybersecurity",
    "pcap",
    "pcapng",
    "wireshark",
    "code generation",
    "nlp"
  ],
  "resources": [
    {{
      "path": "data/text_to_frasm/train.jsonl",
      "description": "Training split (14,000 rows) of ChatML prompt-to-.frasm examples covering all 1,175 L2-L7 protocols and v4.0.0 features."
    }},
    {{
      "path": "data/text_to_frasm/test.jsonl",
      "description": "Test split (3,000 rows) of ChatML prompt-to-.frasm examples covering all 1,175 L2-L7 protocols and v4.0.0 features."
    }},
    {{
      "path": "data/pcap_decompile_and_redact/train.jsonl",
      "description": "Training split (6,500 rows) of multi-linktype PCAPNG captures decompiled and redacted with ChatML messages."
    }},
    {{
      "path": "data/pcap_decompile_and_redact/test.jsonl",
      "description": "Test split (2,000 rows) of multi-linktype PCAPNG captures decompiled and redacted with ChatML messages."
    }},
    {{
      "path": "data/compiler_dpo_repair/train.jsonl",
      "description": "Training split (6,500 rows) of chosen vs rejected .frasm compiler repair pairs with miette help hints."
    }},
    {{
      "path": "data/compiler_dpo_repair/test.jsonl",
      "description": "Test split (2,000 rows) of chosen vs rejected .frasm compiler repair pairs with miette help hints."
    }},
    {{
      "path": "data/frasm_edit_and_refactor/train.jsonl",
      "description": "Training split (6,500 rows) of baseline-to-target .frasm edit and refactoring pairs with ChatML messages."
    }},
    {{
      "path": "data/frasm_edit_and_refactor/test.jsonl",
      "description": "Test split (2,500 rows) of baseline-to-target .frasm edit and refactoring pairs with ChatML messages."
    }},
    {{
      "path": "data/wire_hex_to_frasm_and_summary/train.jsonl",
      "description": "Training split (5,000 rows) of bounded wire hex decoded to .frasm, FrameSummary, and ChatML messages."
    }},
    {{
      "path": "data/wire_hex_to_frasm_and_summary/test.jsonl",
      "description": "Test split (2,000 rows) of bounded wire hex decoded to .frasm, FrameSummary, and ChatML messages."
    }},
    {{
      "path": "data/rlvr_verifiable_tasks/train.jsonl",
      "description": "Training split (5,500 rows) of GRPOTrainer RLVR verifiable .frasm tasks across all 1,175 protocols."
    }},
    {{
      "path": "data/rlvr_verifiable_tasks/test.jsonl",
      "description": "Test split (2,500 rows) of GRPOTrainer RLVR verifiable .frasm tasks across all 1,175 protocols."
    }},
    {{
      "path": "data/eval_benchmark/test.jsonl",
      "description": "Held-out multi-task FrameAssembly-Eval suite (2,000 rows) across all 1,175 protocols."
    }}
  ]
}}
"#
    )
}

/// Builds the Zenodo archival metadata manifest (`datasets/.zenodo.json`).
fn build_zenodo_metadata() -> String {
    format!(
        r#"{{
  "upload_type": "dataset",
  "access_right": "open",
  "title": "FrameAssembly AI Dataset",
  "description": "Deterministic, compiler-verified 60,000-record dataset across 7 configurations and 13 splits for training and evaluating LLMs on FrameAssembly (.frasm) packet code via ChatML SFT (incl. v4.0.0 capture, scoped config, random ranges, direct a..b ranges, iterations, copies, 15-type flows, mac aliases, and 16 automatic prelude flows), multi-linktype PCAPNG decompilation and five-category confidential redaction, expanded DPO compiler repair (incl. v4_structural_migration), .frasm editing/refactoring, bounded wire-hex decoding, GRPOTrainer RLVR verifiable tasks, and the held-out FrameAssembly-Eval benchmark across all 1,175 native L2-L7 protocols.",
  "license": "MIT",
  "version": "{DATASET_VERSION}",
  "publication_date": "{RELEASE_DATE}",
  "creators": [
    {{
      "name": "Winschel, Steve"
    }}
  ],
  "keywords": [
    "frameassembly",
    "frasm",
    "pcap",
    "pcapng",
    "networking",
    "cybersecurity",
    "wireshark",
    "packet-crafting",
    "dpo",
    "rlvr",
    "benchmark"
  ],
  "related_identifiers": [
    {{
      "identifier": "https://github.com/SteveWinschel/FrameAssembly",
      "relation": "isSupplementTo",
      "scheme": "url"
    }},
    {{
      "identifier": "https://frameassembly-lang.dev/",
      "relation": "isDocumentedBy",
      "scheme": "url"
    }}
  ]
}}
"#
    )
}

/// Builds the Citation File Format `1.2.0` manifest (`datasets/CITATION.cff`).
fn build_citation_cff() -> String {
    format!(
        r#"cff-version: 1.2.0
message: "If you use this dataset, please cite it using the metadata below."
type: dataset
title: "FrameAssembly AI Dataset"
version: "{DATASET_VERSION}"
date-released: "{RELEASE_DATE}"
license: MIT
authors:
  - family-names: "Winschel"
    given-names: "Steve"
url: "https://huggingface.co/datasets/{HF_REPO_ID}"
repository-code: "https://github.com/SteveWinschel/FrameAssembly"
keywords:
  - frameassembly
  - frasm
  - pcap
  - pcapng
  - networking
  - cybersecurity
  - dpo
  - rlvr
  - benchmark
"#
    )
}

/// Builds the Hugging Face Dataset Card (`datasets/README.md`) with exact YAML metrics.
fn build_dataset_card(metrics: &[SplitMetrics]) -> String {
    let t2f_train = find_metrics(metrics, "text_to_frasm", "train");
    let t2f_test = find_metrics(metrics, "text_to_frasm", "test");
    let dec_train = find_metrics(metrics, "pcap_decompile_and_redact", "train");
    let dec_test = find_metrics(metrics, "pcap_decompile_and_redact", "test");
    let dpo_train = find_metrics(metrics, "compiler_dpo_repair", "train");
    let dpo_test = find_metrics(metrics, "compiler_dpo_repair", "test");
    let edit_train = find_metrics(metrics, "frasm_edit_and_refactor", "train");
    let edit_test = find_metrics(metrics, "frasm_edit_and_refactor", "test");
    let hex_train = find_metrics(metrics, "wire_hex_to_frasm_and_summary", "train");
    let hex_test = find_metrics(metrics, "wire_hex_to_frasm_and_summary", "test");
    let rlvr_train = find_metrics(metrics, "rlvr_verifiable_tasks", "train");
    let rlvr_test = find_metrics(metrics, "rlvr_verifiable_tasks", "test");
    let eval_test = find_metrics(metrics, "eval_benchmark", "test");

    let t2f_bytes = t2f_train.num_bytes + t2f_test.num_bytes;
    let dec_bytes = dec_train.num_bytes + dec_test.num_bytes;
    let dpo_bytes = dpo_train.num_bytes + dpo_test.num_bytes;
    let edit_bytes = edit_train.num_bytes + edit_test.num_bytes;
    let hex_bytes = hex_train.num_bytes + hex_test.num_bytes;
    let rlvr_bytes = rlvr_train.num_bytes + rlvr_test.num_bytes;
    let eval_bytes = eval_test.num_bytes;
    let total_records: usize = metrics.iter().map(|entry| entry.num_examples).sum();
    let total_bytes: u64 = metrics.iter().map(|entry| entry.num_bytes).sum();

    format!(
        r#"---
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
        num_bytes: {t2f_train_bytes}
        num_examples: {t2f_train_n}
      - name: test
        num_bytes: {t2f_test_bytes}
        num_examples: {t2f_test_n}
    download_size: {t2f_bytes}
    dataset_size: {t2f_bytes}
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
        num_bytes: {dec_train_bytes}
        num_examples: {dec_train_n}
      - name: test
        num_bytes: {dec_test_bytes}
        num_examples: {dec_test_n}
    download_size: {dec_bytes}
    dataset_size: {dec_bytes}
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
        num_bytes: {dpo_train_bytes}
        num_examples: {dpo_train_n}
      - name: test
        num_bytes: {dpo_test_bytes}
        num_examples: {dpo_test_n}
    download_size: {dpo_bytes}
    dataset_size: {dpo_bytes}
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
        num_bytes: {edit_train_bytes}
        num_examples: {edit_train_n}
      - name: test
        num_bytes: {edit_test_bytes}
        num_examples: {edit_test_n}
    download_size: {edit_bytes}
    dataset_size: {edit_bytes}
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
        num_bytes: {hex_train_bytes}
        num_examples: {hex_train_n}
      - name: test
        num_bytes: {hex_test_bytes}
        num_examples: {hex_test_n}
    download_size: {hex_bytes}
    dataset_size: {hex_bytes}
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
        num_bytes: {rlvr_train_bytes}
        num_examples: {rlvr_train_n}
      - name: test
        num_bytes: {rlvr_test_bytes}
        num_examples: {rlvr_test_n}
    download_size: {rlvr_bytes}
    dataset_size: {rlvr_bytes}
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
        num_bytes: {eval_bytes}
        num_examples: {eval_n}
    download_size: {eval_bytes}
    dataset_size: {eval_bytes}
---

# FrameAssembly AI Dataset (`v{DATASET_VERSION}`)

[**Website & Browser Playground**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**1,175-Protocol Docs**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**Discovery Index (`llms.txt`)**](https://frameassembly-lang.dev/llms.txt) • [**LLM Prompt Bundle (`llms-full.txt`)**](https://frameassembly-lang.dev/llms-full.txt) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly) • [**Crates.io**](https://crates.io/crates/frameassembly)

Compiler-verified synthetic dataset for networking and cybersecurity practitioners training or
evaluating LLMs on [FrameAssembly](https://frameassembly-lang.dev/) (`.frasm`,
`text/vnd.frameassembly`) across all **1,175 native Layer 2 through Layer 7 protocols** (`221` L2 /
`138` L3 / `8` L4 / `808` L7), featuring:

- **`1,175 / 1,175` (`100%`) protocol-specific modifier synthesis** (schema-driven typed modifier clauses + 65 curated multi-field domain profiles, fail-closed verified through `parse_program` + `validate_semantics` + `compile_program_with_options`).
- **Stratified `1,175/1,175` protocol recall in every individual split** across all `7` configs (`13` splits) with **strict zero cross-split train/test/eval leakage** across normalized prompts, `.frasm` outputs, and hex inputs.
- **Native 3-turn & 5-turn multi-turn ChatML SFT conversations** (`system`, `user`, `assistant`, plus iterative `user`/`assistant` refinement dialogues on `text_to_frasm` and `frasm_edit_and_refactor`) ready out of the box for Hugging Face TRL `SFTTrainer` across all four SFT configurations.
- **Protocol-specific DPO modifier-hallucination & migration pairs** (`bare_flag_unexpected_arg`, `underscore_modifier`, `multi_arg_modifier_arity`, `out_of_range_numeric_or_enum`, `invalid_transport_override`, `wave3_semantic_bounds`, and `v4_structural_migration`, every row carrying non-empty `miette` `compiler_help`).
- **Dense graded RLVR partial-credit rewards (`0.0..1.0`)** in `contrib/datasets/rlvr_reward.py` (base compilation + fractional protocol/modifier recall + linktype, packet-count, wire-byte, and `frameassembly reverse` roundtrip checks, with `strict_binary=True` for pure `pass@1` evaluation).
- **Companion `protocols.json` & `grammars/`** bundling machine-readable typed schemas, defaults, and transport rules for all `1,175` protocols alongside EBNF, GBNF, and Lark constrained-decoding grammars.

## Split Summary (`{total_records}` records, `{total_bytes}` bytes JSONL)

| Config | Split | Examples | Bytes | File |
| :--- | :--- | ---: | ---: | :--- |
| `text_to_frasm` (default) | `train` | {t2f_train_n} | {t2f_train_bytes} | `data/text_to_frasm/train.jsonl` |
| `text_to_frasm` | `test` | {t2f_test_n} | {t2f_test_bytes} | `data/text_to_frasm/test.jsonl` |
| `pcap_decompile_and_redact` | `train` | {dec_train_n} | {dec_train_bytes} | `data/pcap_decompile_and_redact/train.jsonl` |
| `pcap_decompile_and_redact` | `test` | {dec_test_n} | {dec_test_bytes} | `data/pcap_decompile_and_redact/test.jsonl` |
| `compiler_dpo_repair` | `train` | {dpo_train_n} | {dpo_train_bytes} | `data/compiler_dpo_repair/train.jsonl` |
| `compiler_dpo_repair` | `test` | {dpo_test_n} | {dpo_test_bytes} | `data/compiler_dpo_repair/test.jsonl` |
| `frasm_edit_and_refactor` | `train` | {edit_train_n} | {edit_train_bytes} | `data/frasm_edit_and_refactor/train.jsonl` |
| `frasm_edit_and_refactor` | `test` | {edit_test_n} | {edit_test_bytes} | `data/frasm_edit_and_refactor/test.jsonl` |
| `wire_hex_to_frasm_and_summary` | `train` | {hex_train_n} | {hex_train_bytes} | `data/wire_hex_to_frasm_and_summary/train.jsonl` |
| `wire_hex_to_frasm_and_summary` | `test` | {hex_test_n} | {hex_test_bytes} | `data/wire_hex_to_frasm_and_summary/test.jsonl` |
| `rlvr_verifiable_tasks` | `train` | {rlvr_train_n} | {rlvr_train_bytes} | `data/rlvr_verifiable_tasks/train.jsonl` |
| `rlvr_verifiable_tasks` | `test` | {rlvr_test_n} | {rlvr_test_bytes} | `data/rlvr_verifiable_tasks/test.jsonl` |
| `eval_benchmark` | `test` | {eval_n} | {eval_bytes} | `data/eval_benchmark/test.jsonl` |

## Loading with Hugging Face `datasets`

```python
from datasets import load_dataset

# Default configuration: text_to_frasm (native 3-turn & 5-turn ChatML `messages`)
text_ds = load_dataset("{HF_REPO_ID}", "text_to_frasm")

# Multi-linktype PCAPNG decompilation and 5-category confidentiality redaction
redact_ds = load_dataset("{HF_REPO_ID}", "pcap_decompile_and_redact")

# DPO compiler repair pairs (protocol-specific modifier hallucinations + miette help hints)
dpo_ds = load_dataset("{HF_REPO_ID}", "compiler_dpo_repair")

# Baseline-to-target .frasm editing & refactoring (native 3-turn & 5-turn ChatML + frame/byte deltas)
edit_ds = load_dataset("{HF_REPO_ID}", "frasm_edit_and_refactor")

# Bounded raw wire frame hex to .frasm + structured FrameSummary
hex_ds = load_dataset("{HF_REPO_ID}", "wire_hex_to_frasm_and_summary")

# Conversational RLVR tasks with verifiable compiler kwargs for TRL GRPOTrainer
rlvr_ds = load_dataset("{HF_REPO_ID}", "rlvr_verifiable_tasks")

# Held-out multi-task FrameAssembly-Eval benchmark (all 1,175 protocols)
eval_ds = load_dataset("{HF_REPO_ID}", "eval_benchmark", split="test")
```

## Training with Hugging Face TRL (`SFTTrainer`, `DPOTrainer`, `GRPOTrainer`)

```python
from datasets import load_dataset
from trl import DPOConfig, DPOTrainer, GRPOConfig, GRPOTrainer, SFTConfig, SFTTrainer

# 1. Supervised Fine-Tuning (SFT) directly on native 3-turn & 5-turn ChatML `messages`
sft_ds = load_dataset("{HF_REPO_ID}", "text_to_frasm")
sft_trainer = SFTTrainer(
    model="Qwen/Qwen2.5-Coder-7B-Instruct",
    args=SFTConfig(output_dir="frasm-sft", max_length=2048),
    train_dataset=sft_ds["train"],
    eval_dataset=sft_ds["test"],
)

# 2. Direct Preference Optimization (DPO) on protocol-specific compiler diagnostics
dpo_ds = load_dataset("{HF_REPO_ID}", "compiler_dpo_repair")
dpo_trainer = DPOTrainer(
    model="Qwen/Qwen2.5-Coder-7B-Instruct",
    args=DPOConfig(output_dir="frasm-dpo", beta=0.1),
    train_dataset=dpo_ds["train"],
    eval_dataset=dpo_ds["test"],
)

# 3. Reinforcement Learning with Verifiable Rewards (RLVR) via dense graded `rlvr_reward.py` (`0.0..1.0`)
# Use `contrib/datasets/rlvr_reward.py` from the FrameAssembly GitHub repository (pass `strict_binary=True` for pure pass@1 eval):
from rlvr_reward import format_reward_func, frasm_compiler_reward_func

rlvr_ds = load_dataset("{HF_REPO_ID}", "rlvr_verifiable_tasks")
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
host client {{ ip 192.0.2.10 mac 00:50:56:00:01:10 }}
host server {{ ip 192.0.2.20 mac 00:50:56:00:01:20 }}

capture {{
    client -> server tls clienthello sni "pqc.corp.example" keyshare "x25519mlkem768" wait 5ms
    client <- server tls serverhello keyshare "x25519mlkem768"
}}
```

## Machine-Readable Protocol Catalog & Constrained Decoding Grammars

Bundled machine-readable schemas and grammar files live alongside `data/` for RAG tool-use and syntax-guaranteed `.frasm` decoding:

- `protocols.json` (`schema_version: "1.1"`) — Typed JSON catalog of all `1,175` protocols (`keyword`, `osi_layer`, `category`, `spec_summary`, `transport_class`, `default_tcp`, `default_port`, `requires_ip`, `ipv6_only`, `mctp_linux_sll2`, `supported_transports`, `defaults`, and typed `modifiers`), `16` automatic `prelude_flows` (`name`, `module`, `signature`, `params`, `emitted_packets`, `summary`), and `15` flow `datatypes` (`name`, `allows_random`, `allows_range`, `summary`)
- `grammars/grammar.ebnf` — ISO EBNF specification
- `grammars/frameassembly.gbnf` — `llama.cpp` GBNF grammar
- `grammars/frameassembly.lark` — `llguidance` / Lark grammar

## Dataset Schemas

- **`text_to_frasm`**: `id`, `split`, `instruction`, `frasm`, `osi_layer`, `protocols`, `packet_count`, `wire_bytes`, `packet_ladder`, `first_frame_hex` (capped at `512` hex chars), `messages` (3-turn and 5-turn multi-turn ChatML `system`/`user`/`assistant`).
- **`pcap_decompile_and_redact`**: `id`, `split`, `instruction`, `first_frame_hex`, `packet_count`, `packet_ladder`, `reversed_frasm`, `confidential_counts` (`ip_count`, `mac_and_l2_count`, `names_and_ids_count`, `credentials_count`, `payloads_and_bodies_count`), `redacted_frasm`, `protocols`, `messages`.
- **`compiler_dpo_repair`**: `id`, `split`, `prompt`, `chosen`, `rejected`, `error_category` (including `bare_flag_unexpected_arg`, `underscore_modifier`, `multi_arg_modifier_arity`, `out_of_range_numeric_or_enum`, `invalid_transport_override`, `wave3_semantic_bounds`, `v4_structural_migration`), `compiler_error`, `compiler_help`, `protocols`.
- **`frasm_edit_and_refactor`**: `id`, `split`, `edit_type`, `instruction`, `baseline_frasm`, `target_frasm`, `protocols`, `baseline_packet_count`, `target_packet_count`, `packet_delta`, `baseline_wire_bytes`, `target_wire_bytes`, `wire_byte_delta`, `messages` (3-turn and 5-turn multi-turn ChatML).
- **`wire_hex_to_frasm_and_summary`**: `id`, `split`, `instruction`, `linktype` (`1` Ethernet, `276` `LINUX_SLL2`), `wire_bytes`, `frame_hex_truncated`, `frame_hex` (capped at `768` hex chars), `decompiled_frasm`, `frame_summary` (`endpoints`, `protocol`, `summary`), `protocols`, `messages`.
- **`rlvr_verifiable_tasks`**: `id`, `split`, `task_family`, `difficulty`, `prompt` (ChatML `system`/`user`), `completion` (ChatML `assistant`), `expected_protocols`, `required_modifiers`, `expected_linktypes`, `exact_packet_count`, `min_wire_bytes`, `reference_frasm`, `reference_first_frame_hex` (capped at `512` hex chars).
- **`eval_benchmark`**: `id`, `task_family`, `category`, `difficulty`, `prompt`, `expected_protocols`, `min_packets`, `reference_frasm`, `reference_packet_ladder`.

## Limitations & License

All captures and credentials in this dataset are synthetic and generated from RFC 1918 / RFC 5737
/ RFC 3849 documentation address ranges with no live production traffic. Released as a solo
hobby-project artifact on a best-effort basis under the [MIT License](LICENSE).

## Citation

```bibtex
@dataset{{winschel2027frameassembly,
  author    = {{Winschel, Steve}},
  title     = {{FrameAssembly AI Dataset}},
  version   = {{{DATASET_VERSION}}},
  year      = {{2027}},
  publisher = {{Hugging Face}},
  url       = {{https://huggingface.co/datasets/{HF_REPO_ID}}}
}}
```
"#,
        t2f_train_bytes = t2f_train.num_bytes,
        t2f_train_n = t2f_train.num_examples,
        t2f_test_bytes = t2f_test.num_bytes,
        t2f_test_n = t2f_test.num_examples,
        dec_train_bytes = dec_train.num_bytes,
        dec_train_n = dec_train.num_examples,
        dec_test_bytes = dec_test.num_bytes,
        dec_test_n = dec_test.num_examples,
        dpo_train_bytes = dpo_train.num_bytes,
        dpo_train_n = dpo_train.num_examples,
        dpo_test_bytes = dpo_test.num_bytes,
        dpo_test_n = dpo_test.num_examples,
        edit_train_bytes = edit_train.num_bytes,
        edit_train_n = edit_train.num_examples,
        edit_test_bytes = edit_test.num_bytes,
        edit_test_n = edit_test.num_examples,
        hex_train_bytes = hex_train.num_bytes,
        hex_train_n = hex_train.num_examples,
        hex_test_bytes = hex_test.num_bytes,
        hex_test_n = hex_test.num_examples,
        rlvr_train_bytes = rlvr_train.num_bytes,
        rlvr_train_n = rlvr_train.num_examples,
        rlvr_test_bytes = rlvr_test.num_bytes,
        rlvr_test_n = rlvr_test.num_examples,
        eval_n = eval_test.num_examples,
    )
}

/// Resolves the repository root from `CARGO_MANIFEST_DIR`.
fn resolve_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("contrib/datasets sits two levels below repository root"))
        .to_path_buf()
}

/// Entry point generating `protocols.json`, all seven JSONL datasets (`13` splits, `60,000` records), and metadata.
fn main() {
    assert_eq!(
        ALL_PROTOCOLS.len(),
        1_175,
        "expected 1,175 protocols in ALL_PROTOCOLS"
    );
    let repo_root = resolve_repo_root();
    let schemas = load_protocol_schemas(&repo_root);
    verify_all_protocol_modifiers(&schemas);

    let datasets_root = repo_root.join("datasets");
    if datasets_root.exists() {
        fs::remove_dir_all(&datasets_root)
            .unwrap_or_else(|error| panic!("clean existing datasets/ output root: {error}"));
    }
    fs::create_dir_all(datasets_root.join("data"))
        .unwrap_or_else(|error| panic!("create datasets/data directory: {error}"));

    let mut rng = DeterministicRng::new(GENERATOR_SEED);
    let mut guard = LeakageGuard::default();

    let (mut t2f_train, mut t2f_test) = generate_text_to_frasm(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut t2f_train);
    rng.shuffle(&mut t2f_test);

    let (mut dec_train, mut dec_test, bucket_totals) =
        generate_decompile_and_redact(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut dec_train);
    rng.shuffle(&mut dec_test);

    let (mut dpo_train, mut dpo_test) = generate_dpo_repair(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut dpo_train);
    rng.shuffle(&mut dpo_test);

    let (mut edit_train, mut edit_test) =
        generate_edit_and_refactor(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut edit_train);
    rng.shuffle(&mut edit_test);

    let (mut hex_train, mut hex_test) = generate_wire_hex(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut hex_train);
    rng.shuffle(&mut hex_test);

    let (mut rlvr_train, mut rlvr_test) =
        generate_rlvr_verifiable_tasks(&schemas, &mut rng, &mut guard);
    rng.shuffle(&mut rlvr_train);
    rng.shuffle(&mut rlvr_test);

    let eval_records = generate_eval_benchmark(&schemas, &mut rng, &mut guard);
    guard.assert_disjoint();

    let metrics = vec![
        write_split_file(
            &datasets_root,
            "text_to_frasm",
            "train",
            "data/text_to_frasm/train.jsonl",
            t2f_train.len(),
            &serialize_text_to_frasm_jsonl(&t2f_train),
        ),
        write_split_file(
            &datasets_root,
            "text_to_frasm",
            "test",
            "data/text_to_frasm/test.jsonl",
            t2f_test.len(),
            &serialize_text_to_frasm_jsonl(&t2f_test),
        ),
        write_split_file(
            &datasets_root,
            "pcap_decompile_and_redact",
            "train",
            "data/pcap_decompile_and_redact/train.jsonl",
            dec_train.len(),
            &serialize_decompile_jsonl(&dec_train),
        ),
        write_split_file(
            &datasets_root,
            "pcap_decompile_and_redact",
            "test",
            "data/pcap_decompile_and_redact/test.jsonl",
            dec_test.len(),
            &serialize_decompile_jsonl(&dec_test),
        ),
        write_split_file(
            &datasets_root,
            "compiler_dpo_repair",
            "train",
            "data/compiler_dpo_repair/train.jsonl",
            dpo_train.len(),
            &serialize_dpo_jsonl(&dpo_train),
        ),
        write_split_file(
            &datasets_root,
            "compiler_dpo_repair",
            "test",
            "data/compiler_dpo_repair/test.jsonl",
            dpo_test.len(),
            &serialize_dpo_jsonl(&dpo_test),
        ),
        write_split_file(
            &datasets_root,
            "frasm_edit_and_refactor",
            "train",
            "data/frasm_edit_and_refactor/train.jsonl",
            edit_train.len(),
            &serialize_edit_jsonl(&edit_train),
        ),
        write_split_file(
            &datasets_root,
            "frasm_edit_and_refactor",
            "test",
            "data/frasm_edit_and_refactor/test.jsonl",
            edit_test.len(),
            &serialize_edit_jsonl(&edit_test),
        ),
        write_split_file(
            &datasets_root,
            "wire_hex_to_frasm_and_summary",
            "train",
            "data/wire_hex_to_frasm_and_summary/train.jsonl",
            hex_train.len(),
            &serialize_wire_hex_jsonl(&hex_train),
        ),
        write_split_file(
            &datasets_root,
            "wire_hex_to_frasm_and_summary",
            "test",
            "data/wire_hex_to_frasm_and_summary/test.jsonl",
            hex_test.len(),
            &serialize_wire_hex_jsonl(&hex_test),
        ),
        write_split_file(
            &datasets_root,
            "rlvr_verifiable_tasks",
            "train",
            "data/rlvr_verifiable_tasks/train.jsonl",
            rlvr_train.len(),
            &serialize_rlvr_jsonl(&rlvr_train),
        ),
        write_split_file(
            &datasets_root,
            "rlvr_verifiable_tasks",
            "test",
            "data/rlvr_verifiable_tasks/test.jsonl",
            rlvr_test.len(),
            &serialize_rlvr_jsonl(&rlvr_test),
        ),
        write_split_file(
            &datasets_root,
            "eval_benchmark",
            "test",
            "data/eval_benchmark/test.jsonl",
            eval_records.len(),
            &serialize_eval_jsonl(&eval_records),
        ),
    ];

    copy_static_assets(&repo_root, &datasets_root);
    for (filename, content) in [
        ("protocols.json", build_protocols_json(&schemas)),
        ("README.md", build_dataset_card(&metrics)),
        ("croissant.json", build_croissant_json(&metrics)),
        ("dataset-metadata.json", build_kaggle_metadata()),
        (".zenodo.json", build_zenodo_metadata()),
        ("CITATION.cff", build_citation_cff()),
    ] {
        let bytes = content.as_bytes();
        assert!(
            !bytes.contains(&0x00) && !bytes.contains(&0x0D),
            "raw NUL or CR byte detected in datasets/{filename}"
        );
        fs::write(datasets_root.join(filename), bytes)
            .unwrap_or_else(|error| panic!("write datasets/{filename}: {error}"));
    }

    let total_records: usize = metrics.iter().map(|entry| entry.num_examples).sum();
    let total_jsonl_bytes: u64 = metrics.iter().map(|entry| entry.num_bytes).sum();
    assert_eq!(total_records, 60_000, "total record count must be 60,000");
    println!("Generated {total_records} records ({total_jsonl_bytes} JSONL bytes):");
    for entry in &metrics {
        println!(
            "  {} => {} examples, {} bytes, sha256={}",
            entry.relative_path, entry.num_examples, entry.num_bytes, entry.sha256
        );
    }
    println!(
        "Redaction bucket hits across pcap_decompile_and_redact: b1={}, b2={}, b3={}, b4={}, b5={}",
        bucket_totals.bucket_a_total,
        bucket_totals.bucket_b_total,
        bucket_totals.bucket_c_total,
        bucket_totals.bucket_d_total,
        bucket_totals.bucket_e_total
    );
}
