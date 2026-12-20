//! Deterministic offline dataset generator for the FrameAssembly AI Dataset (`v3.7.0`).
//!
//! Emits four compiler-verified JSONL splits directly into `datasets/data/` plus exact-metrics
//! publication metadata (`datasets/README.md`, `datasets/croissant.json`,
//! `datasets/dataset-metadata.json`, `datasets/.zenodo.json`, `datasets/CITATION.cff`,
//! `datasets/LICENSE`, and `datasets/grammars/*`):
//!
//! 1. `text_to_frasm` (`5,200` train / `500` test): Unique, compiler-verified natural-language
//!    prompts paired with `.frasm` specifications covering all `206` native L2–L7 protocols.
//! 2. `pcap_decompile_and_redact` (`2,025` train / `225` test): Synthetic captures serialized to
//!    `PCAPNG`, decompiled via `reverse_pcap_bytes`, inventoried via `scan_confidential_inventory`,
//!    and sanitized across all five categories via `apply_confidential_redaction`.
//! 3. `compiler_dpo_repair` (`2,025` train / `225` test): Valid `chosen` `.frasm` paired with
//!    genuinely failing `rejected` `.frasm` capturing real `miette::Diagnostic` errors and help.
//! 4. `eval_benchmark` (`350` held-out test tasks): Non-overlapping `FrameAssembly-Eval` suite
//!    covering all `206` protocols at least once plus multi-protocol practitioner workflows.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use frameassembly::ast::registry::{ALL_PROTOCOLS, OsiLayer, ProtocolMeta, TransportClass};
use frameassembly::ast::{Protocol, TransportProto};
use frameassembly::backend::compile_program_with_metadata;
use frameassembly::inspect::format_packet_ladder;
use frameassembly::parser::{parse_program, validate_semantics};
use frameassembly::pcap::serialize_pcapng_with_metadata;
use frameassembly::reverse::confidential::{
    ConfidentialInventory, ConfidentialOptions, apply_confidential_redaction,
    scan_confidential_inventory,
};
use frameassembly::reverse::reverse_pcap_bytes;
use miette::Diagnostic as _;
use sha2::{Digest as _, Sha256};

/// Dataset semantic version matching the FrameAssembly compiler release.
const DATASET_VERSION: &str = "3.7.0";

/// Release date recorded across dataset cards and citation manifests.
const RELEASE_DATE: &str = "2026-12-20";

/// Canonical Hugging Face dataset repository identifier.
const HF_REPO_ID: &str = "SteveWinschel/frameassembly-ai-dataset";

/// Canonical Kaggle dataset slug identifier.
const KAGGLE_DATASET_ID: &str = "stevewinschel/frameassembly-ai-dataset";

/// Fixed PRNG seed ensuring byte-identical generation across runs.
const GENERATOR_SEED: u64 = 0x4652_4153_4D5F_3337;

/// Deterministic 256-bit key passed to `apply_confidential_redaction` for Dataset 2.
const DETERMINISTIC_REDACTION_KEY: [u8; 32] = [
    0x46, 0x52, 0x41, 0x53, 0x4D, 0x2D, 0x44, 0x41, 0x54, 0x41, 0x53, 0x45, 0x54, 0x2D, 0x33, 0x37,
    0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0x0F, 0xF0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1,
];

/// Maximum number of hex characters emitted for `first_frame_hex` (`256` wire bytes).
const MAX_FIRST_FRAME_HEX_CHARS: usize = 512;

/// Target record count for `text_to_frasm/train.jsonl`.
const TEXT_TO_FRASM_TRAIN_COUNT: usize = 5_200;

/// Target record count for `text_to_frasm/test.jsonl`.
const TEXT_TO_FRASM_TEST_COUNT: usize = 500;

/// Target record count for `pcap_decompile_and_redact/train.jsonl`.
const DECOMPILE_TRAIN_COUNT: usize = 2_025;

/// Target record count for `pcap_decompile_and_redact/test.jsonl`.
const DECOMPILE_TEST_COUNT: usize = 225;

/// Target record count for `compiler_dpo_repair/train.jsonl`.
const DPO_TRAIN_COUNT: usize = 2_025;

/// Target record count for `compiler_dpo_repair/test.jsonl`.
const DPO_TEST_COUNT: usize = 225;

/// Target record count for `eval_benchmark/test.jsonl`.
const EVAL_BENCHMARK_COUNT: usize = 350;

/// All five valid `.frasm` duration units accepted after `wait <u64>`.
const DURATION_UNITS: &[&str] = &["ns", "us", "ms", "s", "m"];

/// Practitioner host identifier pairs used across generated examples.
const HOST_PAIRS: &[(&str, &str)] = &[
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

/// Held-out host identifier pairs reserved exclusively for `eval_benchmark`.
const EVAL_HOST_PAIRS: &[(&str, &str)] = &[
    ("eval_src", "eval_dst"),
    ("lab_alpha", "lab_beta"),
    ("bench_client", "bench_server"),
    ("qa_node_a", "qa_node_b"),
];

/// Vendor-OUI unicast MAC prefixes used to populate Category 2 confidential captures.
const VENDOR_MAC_OUIS: &[[u8; 3]] = &[
    [0x00, 0x50, 0x56],
    [0x00, 0x0C, 0x29],
    [0x3C, 0xFD, 0xFE],
    [0x00, 0x1B, 0x17],
    [0xA4, 0x5E, 0x60],
    [0x00, 0x1A, 0x2B],
];

/// Internal domain suffixes used for synthetic hostnames, SNIs, and DNS queries.
const INTERNAL_DOMAINS: &[&str] = &[
    "corp.example",
    "lab.internal",
    "dc1.example.net",
    "ot.example.org",
    "edge.test.local",
    "netops.example",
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
    /// Number of synthesized Ethernet frames.
    packet_count: usize,
    /// Total Ethernet wire bytes across all frames.
    wire_bytes: usize,
    /// Relative-timestamp packet ladder formatted by `format_packet_ladder`.
    packet_ladder: String,
    /// Lowercase hex encoding of the first frame capped at `512` hex characters.
    first_frame_hex: String,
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
    /// Relative-timestamp packet ladder formatted by `format_packet_ladder`.
    packet_ladder: String,
    /// Canonical `.frasm` source emitted by `reverse_pcap_bytes`.
    reversed_frasm: String,
    /// Exact confidential inventory counts scanned from `reversed_frasm`.
    confidential_counts: ConfidentialInventory,
    /// Sanitized `.frasm` output verified with `parse_program`.
    redacted_frasm: String,
    /// Sorted unique lowercase protocol keywords present in the synthetic capture.
    protocols: Vec<String>,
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
    /// Genuinely failing LLM-hallucinated `.frasm` snippet.
    rejected: String,
    /// Named error class bucket describing the defect.
    error_category: String,
    /// Display error message emitted by the FrameAssembly compiler.
    compiler_error: String,
    /// Remediation hint emitted by `miette::Diagnostic::help()`.
    compiler_help: String,
    /// Sorted unique lowercase protocol keywords represented in `chosen`.
    protocols: Vec<String>,
}

/// A single held-out `eval_benchmark` record.
struct EvalBenchmarkRecord {
    /// Unique benchmark task identifier.
    id: String,
    /// Functional evaluation category.
    category: String,
    /// Difficulty rating (`easy`, `medium`, or `hard`).
    difficulty: String,
    /// Held-out practitioner evaluation prompt.
    prompt: String,
    /// Sorted unique lowercase protocol keywords expected in a valid solution.
    expected_protocols: Vec<String>,
    /// Minimum number of Ethernet frames expected when compiled.
    min_packets: usize,
    /// Verified canonical reference `.frasm` solution.
    reference_frasm: String,
    /// Reference packet ladder generated from `reference_frasm`.
    reference_packet_ladder: String,
}

/// Cumulative count of confidential hits observed across Dataset 2.
#[derive(Default)]
struct ConfidentialTotals {
    /// Total IP findings (Category 1).
    ip_total: usize,
    /// Total MAC and L2 discovery findings (Category 2).
    mac_and_l2_total: usize,
    /// Total L7 hostname/domain/URI/ID findings (Category 3).
    names_and_ids_total: usize,
    /// Total credential/token/header findings (Category 4).
    credentials_total: usize,
    /// Total comment/body/payload findings (Category 5).
    payloads_and_bodies_total: usize,
}

impl ConfidentialTotals {
    /// Adds one record's inventory counters into the running totals.
    fn add(&mut self, inventory: &ConfidentialInventory) {
        self.ip_total += inventory.ip_count;
        self.mac_and_l2_total += inventory.mac_and_l2_count;
        self.names_and_ids_total += inventory.names_and_ids_count;
        self.credentials_total += inventory.credentials_count;
        self.payloads_and_bodies_total += inventory.payloads_and_bodies_count;
    }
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

/// Encodes up to `256` bytes from `frame_bytes` as lowercase hex (`<= 512` characters).
fn encode_first_frame_hex(frame_bytes: &[u8]) -> String {
    let capped_length = frame_bytes.len().min(MAX_FIRST_FRAME_HEX_CHARS / 2);
    let mut hex_output = String::with_capacity(capped_length * 2);
    for byte in &frame_bytes[..capped_length] {
        let _ = write!(hex_output, "{byte:02x}");
    }
    hex_output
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
    ALL_PROTOCOLS
        .iter()
        .find(|entry| entry.protocol == protocol)
        .expect("every Protocol variant exists in ALL_PROTOCOLS")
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

/// Parses, semantically validates, and compiles `frasm_source` into a [`CompiledArtifact`].
fn verify_and_compile(frasm_source: &str) -> CompiledArtifact {
    let program = parse_program(frasm_source).unwrap_or_else(|error| {
        panic!("generated .frasm failed parse_program:\n{error}\n---\n{frasm_source}")
    });
    validate_semantics(&program, frasm_source).unwrap_or_else(|error| {
        panic!("generated .frasm failed validate_semantics:\n{error}\n---\n{frasm_source}")
    });
    let (compiled_frames, _) = compile_program_with_metadata(&program).unwrap_or_else(|error| {
        panic!(
            "generated .frasm failed compile_program_with_metadata:\n{error}\n---\n{frasm_source}"
        )
    });
    assert!(
        !compiled_frames.is_empty(),
        "generated .frasm emitted zero frames:\n{frasm_source}"
    );
    let emitted_protocols = program.emitted_protocols();
    let unique_keywords: BTreeSet<String> = emitted_protocols
        .iter()
        .map(|protocol| protocol_meta(*protocol).keyword.to_string())
        .collect();
    let frame_tuples: Vec<(Vec<u8>, u64)> = compiled_frames
        .iter()
        .map(|frame| (frame.data.clone(), frame.timestamp_ns))
        .collect();
    let wire_bytes = compiled_frames.iter().map(|frame| frame.data.len()).sum();
    let packet_ladder = format_packet_ladder(&frame_tuples, &emitted_protocols);
    let first_frame_hex = encode_first_frame_hex(&compiled_frames[0].data);

    CompiledArtifact {
        protocols: unique_keywords.into_iter().collect(),
        osi_layer: classify_osi_layer(&emitted_protocols),
        packet_count: compiled_frames.len(),
        wire_bytes,
        packet_ladder,
        first_frame_hex,
    }
}

/// Returns `true` when `meta` requires IPv4 endpoints exclusively.
fn is_ipv4_only_protocol(meta: &ProtocolMeta) -> bool {
    matches!(meta.keyword, "arp" | "igmp")
}

/// Returns `true` when `meta` requires IPv6 endpoints exclusively.
fn is_ipv6_only_protocol(meta: &ProtocolMeta) -> bool {
    matches!(meta.keyword, "ndp" | "mld" | "srv6")
}

/// Returns a deterministic unicast IPv4 address pair from private or RFC 5737 documentation pools.
fn next_ipv4_pair(rng: &mut DeterministicRng, sequence: usize) -> (String, String) {
    let subnet_b = ((sequence / 250) % 240) as u8 + 1;
    let host_a = ((sequence % 120) as u8) + 1;
    let host_b = host_a.saturating_add(100).min(250);
    match rng.next_usize(6) {
        0 => (
            format!("10.{subnet_b}.1.{host_a}"),
            format!("10.{subnet_b}.2.{host_b}"),
        ),
        1 => (
            format!("172.16.{subnet_b}.{host_a}"),
            format!("172.16.{subnet_b}.{host_b}"),
        ),
        2 => (
            format!("192.168.{subnet_b}.{host_a}"),
            format!("192.168.{subnet_b}.{host_b}"),
        ),
        3 => (format!("192.0.2.{host_a}"), format!("192.0.2.{host_b}")),
        4 => (
            format!("198.51.100.{host_a}"),
            format!("198.51.100.{host_b}"),
        ),
        _ => (format!("203.0.113.{host_a}"), format!("203.0.113.{host_b}")),
    }
}

/// Returns a deterministic unicast IPv6 address pair from `2001:db8::/32` or `fd00::/8`.
fn next_ipv6_pair(rng: &mut DeterministicRng, sequence: usize) -> (String, String) {
    let segment = (sequence % 4096) + 1;
    let suffix_a = (sequence % 900) + 10;
    let suffix_b = suffix_a + 100;
    if rng.next_usize(2) == 0 {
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

/// Returns a deterministic vendor-OUI unicast Ethernet MAC address pair.
fn next_mac_pair(rng: &mut DeterministicRng, sequence: usize) -> (String, String) {
    let oui_a = *rng.choose(VENDOR_MAC_OUIS);
    let oui_b = *rng.choose(VENDOR_MAC_OUIS);
    let octet4 = ((sequence >> 8) & 0xFF) as u8;
    let octet5 = (sequence & 0xFF) as u8;
    let octet6_a = ((sequence * 3 + 1) & 0xFE) as u8;
    let octet6_b = ((sequence * 5 + 2) & 0xFE) as u8;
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

/// Formats a `host <name> { ... }` block with optional IP and optional MAC lines.
fn format_host_block(name: &str, ip_addr: Option<&str>, mac_addr: Option<&str>) -> String {
    match (ip_addr, mac_addr) {
        (Some(ip), Some(mac)) => format!("host {name} {{ ip {ip} mac {mac} }}"),
        (Some(ip), None) => format!("host {name} {{ ip {ip} }}"),
        (None, Some(mac)) => format!("host {name} {{ mac {mac} }}"),
        (None, None) => panic!("host block requires at least ip or mac"),
    }
}

/// Returns an authentic, verified protocol-specific statement suffix (or `""` for bare defaults).
fn protocol_modifier_variant(
    keyword: &str,
    rng: &mut DeterministicRng,
    sequence: usize,
) -> (String, String) {
    let txid = 0x1000u16.wrapping_add((sequence * 17) as u16);
    let domain = *rng.choose(INTERNAL_DOMAINS);
    let path = *rng.choose(WEB_PATHS);
    let port = 49152u16.wrapping_add((sequence % 12000) as u16);
    match keyword {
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
        "udp" => (
            format!("srcport {port} dstport {}", 5000 + (sequence % 4000)),
            format!("UDP datagram from port {port}"),
        ),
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
                    "response txid 0x{txid:04x} qname \"svc.{domain}\" qtype \"a\" rdata \"198.51.100.{}\"",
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
        "tls" => (
            format!("clienthello sni \"portal.{domain}\""),
            format!("TLS ClientHello with SNI portal.{domain}"),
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
        "igmp" => ("query".to_string(), "IGMP membership query".to_string()),
        "mld" => ("query".to_string(), "MLD multicast query".to_string()),
        "bgp" => match sequence % 2 {
            0 => (
                format!("open asn {} holdtime 180", 65000 + (sequence % 500)),
                "BGP OPEN".to_string(),
            ),
            _ => (
                match sequence % 4 {
                    0 => "update prefix \"192.0.2.0/24\"".to_string(),
                    1 => "update prefix \"198.51.100.0/24\"".to_string(),
                    2 => "update prefix \"203.0.113.0/24\"".to_string(),
                    _ => format!(
                        "update prefix \"10.{}.{}.0/24\"",
                        ((sequence / 250) % 250) + 1,
                        (sequence % 250) + 1
                    ),
                },
                "BGP UPDATE prefix announcement".to_string(),
            ),
        },
        "ospf" => match sequence % 2 {
            0 => ("hello areaid 0.0.0.0".to_string(), "OSPF Hello".to_string()),
            _ => ("dbd areaid 0.0.0.0".to_string(), "OSPF DBD".to_string()),
        },
        "bfd" => (
            "state 3 mydisc 101 yourdisc 202".to_string(),
            "BFD control packet".to_string(),
        ),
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
        "pppoe" => (
            format!("padi servicename \"fiber-{}\"", sequence % 50),
            "PPPoE PADI discovery".to_string(),
        ),
        "eapol" => (
            format!("identity \"user{}@{domain}\"", sequence % 90),
            "802.1X EAPOL identity".to_string(),
        ),
        "goose" => (
            format!(
                "appid 0x{:04x} gocbref \"SUB1/LLN0$GO$gcb{}\" stnum {} sqnum 1",
                0x1000 + (sequence % 256),
                sequence % 9,
                (sequence % 50) + 1
            ),
            "IEC 61850 GOOSE frame".to_string(),
        ),
        "modbus" => (
            format!(
                "txid {} unitid 1 readholdingregisters addr {} count 4",
                (sequence % 1000) + 1,
                (sequence % 400) * 2
            ),
            "Modbus read holding registers".to_string(),
        ),
        "dnp3" => (
            format!(
                "read src {} dst {} group 1 variation 2",
                (sequence % 20) + 1,
                (sequence % 20) + 21
            ),
            "DNP3 read request".to_string(),
        ),
        "s7comm" => (
            "readvar".to_string(),
            "Siemens S7comm read variable".to_string(),
        ),
        "bacnet" => (
            "readproperty".to_string(),
            "BACnet read property".to_string(),
        ),
        "opcua" => (
            format!(
                "endpointurl \"opc.tcp://plc-{}.{domain}:4840\"",
                sequence % 20
            ),
            "OPC UA session frame".to_string(),
        ),
        "iec104" => ("testfr".to_string(), "IEC 60870-5-104 TESTFR".to_string()),
        "sip" => (
            format!(
                "invite uri \"sip:user{}@{domain}\" from \"<sip:caller@{domain}>\" callid \"call-{sequence}@{domain}\"",
                sequence % 50
            ),
            "SIP INVITE request".to_string(),
        ),
        "rtp" => (
            format!(
                "pt 0 ssrc 0x{:08x} seq {}",
                0x1234_0000 + sequence,
                sequence % 65000
            ),
            "RTP media frame".to_string(),
        ),
        "mqtt" => (
            format!(
                "publish clientid \"sensor-{}\" topic \"site/rack/{}/temp\"",
                sequence % 99,
                sequence % 20
            ),
            "MQTT publish message".to_string(),
        ),
        "kafka" => (
            format!("metadata clientid \"worker-{}\"", sequence % 50),
            "Kafka metadata request".to_string(),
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
        "gtpc" => (
            format!(
                "createsessionrequest imsi \"3104101234{:05}\" apn \"iot.{domain}\"",
                sequence % 99999
            ),
            "GTPv2-C Create Session Request".to_string(),
        ),
        "pfcp" => (
            format!("nodeid \"smf-{}.{domain}\"", sequence % 20),
            "PFCP signaling message".to_string(),
        ),
        "ngap" => (
            format!("ranname \"gnb-{}\"", sequence % 40),
            "5G NGAP signaling frame".to_string(),
        ),
        "s1ap" => (
            format!("enbname \"enb-{}\"", sequence % 40),
            "LTE S1AP signaling frame".to_string(),
        ),
        "doip" => (
            format!(
                "vehiclevin vin \"1HGCM82633A{:06}\"",
                100000 + (sequence % 899999)
            ),
            "DoIP vehicle identification frame".to_string(),
        ),
        "smtp" => (
            format!("mailfrom \"alert@{domain}\" rcptto \"noc@{domain}\" body \"health digest\""),
            "SMTP mail transaction".to_string(),
        ),
        "ldap" => (
            format!(
                "searchreq basedn \"dc=lab,dc=example\" filter \"(uid=svc{})\"",
                sequence % 50
            ),
            "LDAP search request".to_string(),
        ),
        "dhcp" => (
            format!("discover hostname \"host-{}\"", sequence % 99),
            "DHCP Discover".to_string(),
        ),
        "ntp" => (
            "vn 4 mode 3".to_string(),
            "NTPv4 client request".to_string(),
        ),
        "smb" => (
            format!("share \"logs\" filename \"trace-{}.pcap\"", sequence % 50),
            "SMB file access".to_string(),
        ),
        "nfs" => (
            format!("path \"/exports/lab/item-{}\"", sequence % 90),
            "NFS path request".to_string(),
        ),
        "tftp" => (
            format!("filename \"boot-{}.cfg\"", sequence % 50),
            "TFTP file request".to_string(),
        ),
        "ssh" => ("kexinit".to_string(), "SSH key exchange init".to_string()),
        "redis" => ("cmd \"PING\"".to_string(), "Redis PING command".to_string()),
        "postgres" => (
            format!("user \"app{}\" db \"telemetry\"", sequence % 20),
            "PostgreSQL startup".to_string(),
        ),
        "mysql" => (
            format!("user \"svc{}\" db \"metrics\"", sequence % 20),
            "MySQL packet".to_string(),
        ),
        _ => (String::new(), format!("default {keyword} frame")),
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

/// Generates a rich single-protocol `.frasm` program and matching practitioner instruction.
fn build_single_protocol_example(
    meta: &ProtocolMeta,
    rng: &mut DeterministicRng,
    sequence: usize,
    use_eval_hosts: bool,
    force_style: Option<usize>,
) -> (String, String) {
    let style = force_style.unwrap_or_else(|| rng.next_usize(12));
    let (host_a, host_b) = if use_eval_hosts {
        *rng.choose(EVAL_HOST_PAIRS)
    } else {
        *rng.choose(HOST_PAIRS)
    };
    let transport_override = if style == 3 {
        choose_transport_override(meta, rng, true)
    } else if style == 8 {
        choose_transport_override(meta, rng, false)
    } else {
        None
    };

    let needs_ip = meta.requires_ip() || transport_override.is_some();
    let use_ipv6 = if !needs_ip || is_ipv4_only_protocol(meta) {
        false
    } else if is_ipv6_only_protocol(meta) {
        true
    } else {
        matches!(style, 1 | 6) || (style == 9 && rng.next_usize(2) == 0)
    };

    let (mac_a, mac_b) = next_mac_pair(rng, sequence + if use_eval_hosts { 50_000 } else { 0 });
    let (host_def_a, host_def_b, topo_desc) = if !needs_ip {
        let include_explicit_mac = style != 0;
        let owned_mac_a = if include_explicit_mac {
            mac_a.clone()
        } else {
            format!(
                "02:00:00:00:{:02x}:{:02x}",
                (sequence >> 8) & 0xFF,
                sequence & 0xFE
            )
        };
        let owned_mac_b = if include_explicit_mac {
            mac_b.clone()
        } else {
            format!(
                "02:00:00:01:{:02x}:{:02x}",
                (sequence >> 8) & 0xFF,
                (sequence & 0xFE) + 1
            )
        };
        (
            format_host_block(host_a, None, Some(&owned_mac_a)),
            format_host_block(host_b, None, Some(&owned_mac_b)),
            "Layer 2 MAC-only".to_string(),
        )
    } else if use_ipv6 {
        let (ip_a, ip_b) = next_ipv6_pair(rng, sequence + if use_eval_hosts { 20_000 } else { 0 });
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
        let (ip_a, ip_b) = next_ipv4_pair(rng, sequence + if use_eval_hosts { 20_000 } else { 0 });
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

    let (proto_mods, detail_desc) = if style == 0 {
        (String::new(), format!("minimal {}", meta.keyword))
    } else {
        protocol_modifier_variant(meta.keyword, rng, sequence)
    };
    // Fail closed if a protocol_modifier_variant snippet ever fails to parse.
    if !proto_mods.is_empty() {
        let candidate_check = format!(
            "{host_def_a}\n{host_def_b}\ncompile {{\n    {host_a} -> {host_b} {} {proto_mods}\n}}",
            meta.keyword
        );
        parse_program(&candidate_check).unwrap_or_else(|error| {
            panic!(
                "invalid protocol_modifier_variant for {}: {proto_mods}\n{error}",
                meta.keyword
            )
        });
    }

    let mut modifiers = Vec::new();
    let mut notes = Vec::new();
    if !proto_mods.is_empty() {
        modifiers.push(proto_mods);
    }
    if let Some(transport_name) = transport_override {
        modifiers.push(format!("transport {transport_name}"));
        notes.push(format!("over {transport_name}"));
    }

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
        4 => {
            if needs_ip {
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
            if rng.next_usize(2) == 0 {
                let text = *rng.choose(SAMPLE_PAYLOADS);
                modifiers.push(format!("payload \"{text}-{}\"", sequence % 97));
                notes.push("with ASCII payload".to_string());
            } else {
                let hex = *rng.choose(SAMPLE_HEX_PAYLOADS);
                modifiers.push(format!("hexpayload \"{hex}\""));
                notes.push("with hex payload".to_string());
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

    let suffix = if modifiers.is_empty() {
        String::new()
    } else {
        format!(" {}", modifiers.join(" "))
    };

    // Always append a wait when using repeat/flow style so timestamps differ cleanly.
    let frasm = if style == 6 || style == 11 {
        let repeat_count = rng.range_u64(2, 5);
        let unit = *rng.choose(DURATION_UNITS);
        let wait_value = rng.range_u64(1, 25);
        let flow_name = format!("{}_flow_{}", meta.keyword, sequence % 97);
        let wait_clause = if suffix.contains(" wait ") {
            String::new()
        } else {
            format!(" wait {wait_value}{unit}")
        };
        notes.push(format!("inside flow {flow_name} repeated {repeat_count}x"));
        format!(
            "{host_def_a}\n{host_def_b}\nflow {flow_name}(a, b) {{\n    a -> b {}{suffix}{wait_clause}\n}}\ncompile {{\n    repeat {repeat_count} {{\n        {flow_name}({host_a}, {host_b})\n    }}\n}}",
            meta.keyword
        )
    } else if style == 1 && rng.next_usize(2) == 0 {
        let flow_name = format!("send_{}_{}", meta.keyword, sequence % 53);
        format!(
            "{host_def_a}\n{host_def_b}\nflow {flow_name}(src, dst) {{\n    src -> dst {}{suffix}\n}}\ncompile {{\n    {flow_name}({host_a}, {host_b})\n}}",
            meta.keyword
        )
    } else {
        format!(
            "{host_def_a}\n{host_def_b}\ncompile {{\n    {host_a} -> {host_b} {}{suffix}\n}}",
            meta.keyword
        )
    };

    let mut prompt = format!(
        "Write a FrameAssembly (.frasm) program emitting {detail_desc} ({}) over a {topo_desc} topology between {host_a} and {host_b}",
        meta.layer.as_str()
    );
    if !notes.is_empty() {
        prompt.push_str(", ");
        prompt.push_str(&notes.join(", "));
    }
    prompt.push('.');

    // Fall back cleanly if an optional modifier combination (e.g., badfcs/payload/transport) is rejected.
    if parse_program(&frasm).is_ok() {
        (prompt, frasm)
    } else {
        let fallback_frasm = format!(
            "{host_def_a}\n{host_def_b}\ncompile {{\n    {host_a} -> {host_b} {}\n}}",
            meta.keyword
        );
        let fallback_prompt = format!(
            "Write a minimal FrameAssembly (.frasm) program sending {} ({}) between {host_a} and {host_b} over {topo_desc}.",
            meta.keyword,
            meta.layer.as_str()
        );
        (fallback_prompt, fallback_frasm)
    }
}

/// Generates a realistic multi-protocol lifecycle `.frasm` program and practitioner instruction.
fn build_multi_protocol_example(
    rng: &mut DeterministicRng,
    sequence: usize,
    use_eval_hosts: bool,
) -> (String, String, String) {
    let (host_a, host_b) = if use_eval_hosts {
        *rng.choose(EVAL_HOST_PAIRS)
    } else {
        *rng.choose(HOST_PAIRS)
    };
    let (ip_a, ip_b) = next_ipv4_pair(rng, sequence + if use_eval_hosts { 70_000 } else { 10_000 });
    let (mac_a, mac_b) =
        next_mac_pair(rng, sequence + if use_eval_hosts { 70_000 } else { 10_000 });
    let domain = *rng.choose(INTERNAL_DOMAINS);
    let path = *rng.choose(WEB_PATHS);
    let sport = 49152 + ((sequence * 13) % 12000);
    let txid = 0x2000u16.wrapping_add((sequence * 31) as u16);
    let vlan_id = 10 + (sequence % 3000);
    let wait_ms = 1 + (sequence % 25);
    let repeat_count = 2 + (sequence % 3);

    let (category, prompt, frasm) = match sequence % 12 {
        0 => (
            "tcp_http_lifecycle",
            format!(
                "Create a FrameAssembly (.frasm) TCP 3-way handshake plus HTTP GET {path} and 200 OK response between {host_a} ({ip_a}) and {host_b} ({ip_b}) on port 80."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\nflow web_session(c, s) {{\n    c -> s tcp syn srcport {sport} dstport 80 win 65535 mss 1460 wait {wait_ms}ms\n    c <- s tcp syn ack win 65535 mss 1460 wait {wait_ms}ms\n    c -> s tcp ack wait {wait_ms}ms\n    c -> s http get uri \"{path}\" hosthdr \"web.{domain}\" wait {wait_ms}ms\n    c <- s http status 200 reason \"OK\" body \"ok\" wait {wait_ms}ms\n}}\ncompile {{\n    web_session({host_a}, {host_b})\n}}"
            ),
        ),
        1 => (
            "dns_tls_workflow",
            format!(
                "Generate a .frasm capture showing DNS A lookup/response for app.{domain} followed by a TLS ClientHello with SNI app.{domain} between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"app.{domain}\" qtype \"a\" wait {wait_ms}ms\n    {host_a} <- {host_b} dns response txid 0x{txid:04x} qname \"app.{domain}\" qtype \"a\" rdata \"{ip_b}\" wait {wait_ms}ms\n    {host_a} -> {host_b} tls clienthello sni \"app.{domain}\" wait {wait_ms}ms\n}}"
            ),
        ),
        2 => (
            "snmpv3_syslog_telemetry",
            format!(
                "Write a .frasm monitoring workflow sending an encrypted SNMPv3 authPriv trap and a Syslog event from {host_a} to {host_b} over VLAN {vlan_id}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    {host_a} -> {host_b} vlan {vlan_id} snmp3 trap user \"nms{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthKey12345\" priv aes \"PrivKey12345\" oid 1.3.6.1.6.3.1.1.5.3 wait {wait_ms}ms\n    {host_a} -> {host_b} vlan {vlan_id} syslog severity 3 facility 16 msg \"link state alert {}\"\n}}",
                sequence % 99,
                sequence & 0xFF_FFFF,
                sequence % 500
            ),
        ),
        3 => (
            "industrial_ot_suite",
            format!(
                "Build a .frasm OT/SCADA polling sequence with Modbus, DNP3, and S7comm traffic between {host_a} ({ip_a}) and {host_b} ({ip_b})."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ot_poll(m, p) {{\n    m -> p modbus txid {} unitid 1 readholdingregisters addr {} count 4 wait {wait_ms}ms\n    m -> p dnp3 read src {} dst {} group 1 variation 2 wait {wait_ms}ms\n    m -> p s7comm readvar wait {wait_ms}ms\n}}\ncompile {{\n    ot_poll({host_a}, {host_b})\n}}",
                (sequence % 900) + 1,
                (sequence % 200) * 2,
                (sequence % 15) + 1,
                (sequence % 15) + 20
            ),
        ),
        4 => (
            "telecom_5g_core",
            format!(
                "Author a .frasm 5G core signaling exchange combining NGAP, PFCP, and GTPv2-C between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} ngap ranname \"gnb-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} pfcp nodeid \"smf-{}.{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} gtpc createsessionrequest imsi \"3104101234{:05}\" apn \"5g.{domain}\"\n}}",
                sequence % 99,
                sequence % 50,
                sequence % 99999
            ),
        ),
        5 => (
            "routing_control_plane",
            format!(
                "Create a .frasm routing control-plane trace with BGP OPEN, OSPF Hello, and BFD control packets repeated {repeat_count} times between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow route_sync(a, b) {{\n    a -> b bgp open asn {} holdtime 180 wait {wait_ms}ms\n    a -> b ospf hello areaid 0.0.0.0 wait {wait_ms}ms\n    a -> b bfd state 3 mydisc 101 yourdisc 202 wait {wait_ms}ms\n}}\ncompile {{\n    repeat {repeat_count} {{\n        route_sync({host_a}, {host_b})\n    }}\n}}",
                65000 + (sequence % 400)
            ),
        ),
        6 => (
            "voip_sip_rtp",
            format!(
                "Write a .frasm VoIP call setup and media sequence using SIP INVITE, RTP, and RTCP between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} sip invite uri \"sip:callee@{domain}\" from \"<sip:caller@{domain}>\" callid \"call-{sequence}@{domain}\" wait {wait_ms}ms\n    {host_a} -> {host_b} rtp pt 0 ssrc 0x{:08x} seq {} wait {wait_ms}ms\n    {host_a} -> {host_b} rtcp sr\n}}",
                0x5000_0000 + sequence,
                sequence % 50000
            ),
        ),
        7 => (
            "dhcp_dns_icmp_boot",
            format!(
                "Generate a .frasm endpoint onboarding capture with DHCP Discover, DNS query, and ICMP echo ping between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    {host_a} -> {host_b} dhcp discover hostname \"ws-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"portal.{domain}\" qtype \"a\" wait {wait_ms}ms\n    {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    {host_a} <- {host_b} icmp echoreply\n}}",
                sequence % 99
            ),
        ),
        8 => (
            "enterprise_aaa_smb",
            format!(
                "Write a .frasm enterprise authentication and file-access trace with RADIUS, LDAP, and SMB between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} radius accessrequest user \"svc{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} ldap searchreq basedn \"dc=corp,dc=example\" filter \"(uid=svc{})\" wait {wait_ms}ms\n    {host_a} -> {host_b} smb share \"ops\" filename \"audit-{}.log\"\n}}",
                sequence % 90,
                sequence % 90,
                sequence % 500
            ),
        ),
        9 => (
            "qos_qinq_mpls_tunnels",
            format!(
                "Create a .frasm overlay/QoS test combining VXLAN, Geneve, and GRE over QinQ/MPLS tags with DSCP 46 between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    {host_a} -> {host_b} qinq {} innervlan {} dscp 46 vxlan vni {} wait {wait_ms}ms\n    {host_a} -> {host_b} mpls {} exp 5 geneve vni {} wait {wait_ms}ms\n    {host_a} -> {host_b} gre grekey {} ttl 64\n}}",
                100 + (sequence % 900),
                10 + (sequence % 500),
                1000 + (sequence % 9000),
                100 + (sequence % 5000),
                2000 + (sequence % 9000),
                500 + (sequence % 900)
            ),
        ),
        10 => (
            "iot_pubsub_telemetry",
            format!(
                "Produce a .frasm IoT messaging sequence with MQTT publish, CoAP, and AMQP between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} mqtt publish clientid \"gw-{}\" topic \"plant/line/{}/metric\" wait {wait_ms}ms\n    {host_a} -> {host_b} coap uripath \"/sensors/temp\" wait {wait_ms}ms\n    {host_a} -> {host_b} amqp\n}}",
                sequence % 99,
                sequence % 25
            ),
        ),
        _ => (
            "l2_campus_discovery",
            format!(
                "Author a Layer 2 MAC-only .frasm campus switch discovery trace combining LLDP, CDP, STP, and LACP between {host_a} and {host_b}."
            ),
            format!(
                "host {host_a} {{ mac {mac_a} }}\nhost {host_b} {{ mac {mac_b} }}\ncompile {{\n    {host_a} -> {host_b} lldp chassisid \"sw-{}\" portid \"Gi0/{}\" sysname \"acc-{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} cdp deviceid \"core-{}\" portid \"Eth1/{}\" wait {wait_ms}ms\n    {host_a} -> {host_b} stp rstp cost {} wait {wait_ms}ms\n    {host_a} -> {host_b} lacp\n}}",
                sequence % 90,
                (sequence % 48) + 1,
                sequence % 90,
                sequence % 30,
                (sequence % 24) + 1,
                2000 + (sequence % 10000)
            ),
        ),
    };

    (category.to_string(), prompt, frasm)
}

/// Generates Dataset 1 (`text_to_frasm`: `5,200` train / `500` test) with 100% unique `id` and `frasm`.
fn generate_text_to_frasm(
    rng: &mut DeterministicRng,
    seen_frasm: &mut HashSet<String>,
) -> (Vec<TextToFrasmRecord>, Vec<TextToFrasmRecord>) {
    let mut train_records = Vec::with_capacity(TEXT_TO_FRASM_TRAIN_COUNT);
    let mut test_records = Vec::with_capacity(TEXT_TO_FRASM_TEST_COUNT);
    let mut sequence = 0usize;

    // Step 1: guarantee all 206 protocols appear in train (and also 206 distinct examples in test).
    for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let mut inserted = false;
        while !inserted {
            sequence += 1;
            let forced = Some(index % 12);
            let (prompt, frasm) = build_single_protocol_example(meta, rng, sequence, false, forced);
            if seen_frasm.insert(frasm.clone()) {
                let artifact = verify_and_compile(&frasm);
                train_records.push(TextToFrasmRecord {
                    id: format!("t2f_train_{:05}", train_records.len() + 1),
                    split: "train".to_string(),
                    instruction: prompt,
                    frasm,
                    artifact,
                });
                inserted = true;
            }
        }
    }

    for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let mut inserted = false;
        while !inserted {
            sequence += 1;
            let forced = Some((index + 5) % 12);
            let (prompt, frasm) = build_single_protocol_example(meta, rng, sequence, false, forced);
            if seen_frasm.insert(frasm.clone()) {
                let artifact = verify_and_compile(&frasm);
                test_records.push(TextToFrasmRecord {
                    id: format!("t2f_test_{:05}", test_records.len() + 1),
                    split: "test".to_string(),
                    instruction: prompt,
                    frasm,
                    artifact,
                });
                inserted = true;
            }
        }
    }

    // Step 2: fill train with balanced coverage across all 206 protocols + multi-protocol flows.
    let mut protocol_cursor = 0usize;
    while train_records.len() < TEXT_TO_FRASM_TRAIN_COUNT {
        sequence += 1;
        let (prompt, frasm) = if train_records.len() % 4 == 0 {
            let (_, multi_prompt, multi_frasm) = build_multi_protocol_example(rng, sequence, false);
            (multi_prompt, multi_frasm)
        } else {
            let meta = &ALL_PROTOCOLS[protocol_cursor % ALL_PROTOCOLS.len()];
            protocol_cursor += 1;
            build_single_protocol_example(meta, rng, sequence, false, None)
        };
        if seen_frasm.insert(frasm.clone()) {
            let artifact = verify_and_compile(&frasm);
            train_records.push(TextToFrasmRecord {
                id: format!("t2f_train_{:05}", train_records.len() + 1),
                split: "train".to_string(),
                instruction: prompt,
                frasm,
                artifact,
            });
        }
    }

    // Step 3: fill remaining test split slots with diverse single- and multi-protocol examples.
    while test_records.len() < TEXT_TO_FRASM_TEST_COUNT {
        sequence += 1;
        let (prompt, frasm) = if test_records.len() % 3 == 0 {
            let (_, multi_prompt, multi_frasm) = build_multi_protocol_example(rng, sequence, false);
            (multi_prompt, multi_frasm)
        } else {
            let meta = &ALL_PROTOCOLS[protocol_cursor % ALL_PROTOCOLS.len()];
            protocol_cursor += 1;
            build_single_protocol_example(meta, rng, sequence, false, None)
        };
        if seen_frasm.insert(frasm.clone()) {
            let artifact = verify_and_compile(&frasm);
            test_records.push(TextToFrasmRecord {
                id: format!("t2f_test_{:05}", test_records.len() + 1),
                split: "test".to_string(),
                instruction: prompt,
                frasm,
                artifact,
            });
        }
    }

    (train_records, test_records)
}

/// Builds a synthetic capture `.frasm` rich in confidential items across all five categories.
fn build_sensitive_capture_source(rng: &mut DeterministicRng, sequence: usize) -> (String, String) {
    let (ip_a, ip_b) = next_ipv4_pair(rng, sequence + 30_000);
    let (ip6_a, ip6_b) = next_ipv6_pair(rng, sequence + 30_000);
    let (mac_a, mac_b) = next_mac_pair(rng, sequence + 30_000);
    let domain = *rng.choose(INTERNAL_DOMAINS);
    let path = *rng.choose(WEB_PATHS);
    let payload = *rng.choose(SAMPLE_PAYLOADS);
    let hex_payload = *rng.choose(SAMPLE_HEX_PAYLOADS);
    let comment = *rng.choose(SAMPLE_COMMENTS);
    let user_num = (sequence % 900) + 100;
    let txid = 0x4000u16.wrapping_add((sequence * 19) as u16);

    match sequence % 10 {
        0 => (
            "Decompile this HTTP and SNMPv2 capture into canonical .frasm and redact all confidential IPs, MACs, hostnames, credentials, and payloads.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 http post uri \"{path}?token=tok{sequence}\" hosthdr \"portal.{domain}\" header \"Authorization\" \"Bearer secret{sequence}\" body \"user=alice{user_num}\" comment \"{comment}\" wait 5ms\n    host1 -> host2 snmp2 get community \"corpComm{user_num}\" varbind 1.3.6.1 string \"device-note-{sequence}\" payload \"{payload}\"\n}}"
            ),
        ),
        1 => (
            "Reverse this DNS, TLS, and Syslog PCAPNG capture to .frasm and apply five-category confidentiality redaction.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 dns response txid 0x{txid:04x} qname \"api.{domain}\" qtype \"a\" rdata \"{ip_b}\" wait 4ms\n    host1 -> host2 tls clienthello sni \"vault.{domain}\" wait 4ms\n    host1 -> host2 syslog severity 4 facility 16 hostname \"fw-{user_num}.{domain}\" msg \"login failure user{user_num}\" comment \"{comment}\"\n}}"
            ),
        ),
        2 => (
            "Decompile this SNMPv3 authPriv and TCP capture into .frasm and sanitize addresses, USM secrets, TCP options, and comments.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 snmp3 trap user \"admin{user_num}\" engineid \"80001f8880{:06x}\" contextname \"prod\" auth sha256 \"AuthSecret{user_num}\" priv aes \"PrivSecret{user_num}\" oid 1.3.6.1.6.3.1.1.5.3 wait 5ms\n    host1 -> host2 tcp syn tcpao \"010203040506{:04x}\" hexpayload \"{hex_payload}\" comment \"{comment}\"\n}}",
                sequence & 0xFF_FFFF,
                sequence & 0xFFFF
            ),
        ),
        3 => (
            "Reverse this SIP VoIP and RADIUS capture into .frasm and anonymize IPs, MACs, URIs, call IDs, credentials, and payloads.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 sip invite uri \"sip:user{user_num}@pbx.{domain}\" from \"<sip:caller{user_num}@pbx.{domain}>\" callid \"call-{sequence}@pbx.{domain}\" body \"sdp-{sequence}\" wait 6ms\n    host1 -> host2 radius accessrequest user \"rad{user_num}\" callingid \"00-50-56-{:02x}-{:02x}-{:02x}\" payload \"{payload}\"\n}}",
                (sequence >> 16) & 0xFF,
                (sequence >> 8) & 0xFF,
                sequence & 0xFF
            ),
        ),
        4 => (
            "Decompile this L2 LLDP, CDP, and PPPoE discovery capture into .frasm and scrub vendor MACs and L2 discovery identifiers.".to_string(),
            format!(
                "host host1 {{ mac {mac_a} }}\nhost host2 {{ mac {mac_b} }}\ncompile {{\n    host1 -> host2 lldp chassisid \"sw-{user_num}\" portid \"Gi1/0/{}\" sysname \"leaf-{user_num}.{domain}\" sysdesc \"campus-prod\" comment \"{comment}\" wait 5ms\n    host1 -> host2 cdp deviceid \"core-{user_num}\" portid \"Eth1/1\" platform \"Switch\" wait 5ms\n    host1 -> host2 pppoe padi servicename \"fiber-{user_num}\" acname \"bng-{user_num}\" hostuniq \"{:08x}\"\n}}",
                (sequence % 48) + 1,
                sequence
            ),
        ),
        5 => (
            "Reverse this LDAP, SMTP, and HTTP capture into .frasm and redact directory DNs, email addresses, auth headers, and bodies.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 smtp mailfrom \"alice{user_num}@{domain}\" rcptto \"bob{user_num}@{domain}\" body \"internal memo {sequence}\" wait 5ms\n    host1 -> host2 ldap searchreq basedn \"dc=corp,dc=example\" filter \"(uid=alice{user_num})\" wait 5ms\n    host1 -> host2 http get uri \"/api/profile\" hosthdr \"sso.{domain}\" header \"Cookie\" \"sid=cookie{sequence}\"\n}}"
            ),
        ),
        6 => (
            "Decompile this IPv6 DNS, TLS, and HTTP capture into .frasm and anonymize IPv6 prefixes, MACs, domains, and headers.".to_string(),
            format!(
                "host host1 {{ ip {ip6_a} mac {mac_a} }}\nhost host2 {{ ip {ip6_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 dns query txid 0x{txid:04x} qname \"v6-{user_num}.{domain}\" qtype \"aaaa\" wait 3ms\n    host1 -> host2 tls clienthello sni \"edge-{user_num}.{domain}\" wait 3ms\n    host1 -> host2 http get uri \"{path}\" hosthdr \"edge-{user_num}.{domain}\" header \"Authorization\" \"Bearer v6tok{sequence}\" comment \"{comment}\"\n}}"
            ),
        ),
        7 => (
            "Reverse this mobile core GTP-C, PFCP, and Diameter capture into .frasm and redact IMSI, APN, node IDs, and session IDs.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 gtpc createsessionrequest imsi \"3104101234{:05}\" apn \"iot.{domain}\" wait 4ms\n    host1 -> host2 pfcp nodeid \"upf-{user_num}.{domain}\" wait 4ms\n    host1 -> host2 diameter originhost \"hss-{user_num}.{domain}\" realm \"{domain}\" sessionid \"sess-{sequence}\"\n}}",
                sequence % 99999
            ),
        ),
        8 => (
            "Decompile this OT/automotive DoIP, Modbus, and GOOSE capture into .frasm and sanitize VINs, IPs, MACs, and raw payloads.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 doip vehiclevin vin \"1HGCM82633A{:06}\" wait 5ms\n    host1 -> host2 modbus txid {} unitid 1 readholdingregisters addr {} count 2 payload \"{payload}\" wait 5ms\n    host1 -> host2 mqtt publish clientid \"plc-{user_num}\" topic \"site/{user_num}/voltage\"\n}}",
                100000 + (sequence % 899999),
                (sequence % 500) + 1,
                (sequence % 100) * 2
            ),
        ),
        _ => (
            "Reverse this capture combining UDP hexpayload, EAPOL identity, and TFTP filename into .frasm and redact all five confidentiality categories.".to_string(),
            format!(
                "host host1 {{ ip {ip_a} mac {mac_a} }}\nhost host2 {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    host1 -> host2 eapol identity \"tech{user_num}@{domain}\" wait 4ms\n    host1 -> host2 tftp filename \"switch-{user_num}.cfg\" wait 4ms\n    host1 -> host2 udp dstport {} hexpayload \"{hex_payload}\" comment \"{comment}\"\n}}",
                5000 + (sequence % 2000)
            ),
        ),
    }
}

/// Generates Dataset 2 (`pcap_decompile_and_redact`: `2,025` train / `225` test).
fn generate_decompile_and_redact(
    rng: &mut DeterministicRng,
) -> (
    Vec<DecompileRecord>,
    Vec<DecompileRecord>,
    ConfidentialTotals,
) {
    let total_needed = DECOMPILE_TRAIN_COUNT + DECOMPILE_TEST_COUNT;
    let options = ConfidentialOptions {
        key: DETERMINISTIC_REDACTION_KEY,
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };

    let mut all_records = Vec::with_capacity(total_needed);
    let mut seen_reversed = HashSet::with_capacity(total_needed);
    let mut totals = ConfidentialTotals::default();
    let mut sequence = 0usize;

    while all_records.len() < total_needed {
        sequence += 1;
        let (instruction, source_frasm) = build_sensitive_capture_source(rng, sequence);
        let program = parse_program(&source_frasm).unwrap_or_else(|error| {
            panic!("decompile seed failed parse:\n{error}\n---\n{source_frasm}")
        });
        validate_semantics(&program, &source_frasm).unwrap_or_else(|error| {
            panic!("decompile seed failed semantics:\n{error}\n---\n{source_frasm}")
        });
        let (compiled_frames, host_mappings) = compile_program_with_metadata(&program)
            .unwrap_or_else(|error| {
                panic!("decompile seed failed compile:\n{error}\n---\n{source_frasm}")
            });
        let pcapng_frames: Vec<(Vec<u8>, u64, Option<String>)> = compiled_frames
            .iter()
            .map(|frame| {
                (
                    frame.data.clone(),
                    frame.timestamp_ns,
                    frame.comment.clone(),
                )
            })
            .collect();
        let pcapng_bytes = serialize_pcapng_with_metadata(&pcapng_frames, &host_mappings)
            .unwrap_or_else(|error| panic!("serialize_pcapng_with_metadata failed: {error}"));
        let reverse_output = reverse_pcap_bytes(&pcapng_bytes)
            .unwrap_or_else(|error| panic!("reverse_pcap_bytes failed: {error}"));

        if !seen_reversed.insert(reverse_output.frasm.clone()) {
            continue;
        }

        let inventory = scan_confidential_inventory(&reverse_output.frasm)
            .unwrap_or_else(|error| panic!("scan_confidential_inventory failed: {error}"));
        let redacted_frasm = apply_confidential_redaction(&reverse_output.frasm, &options)
            .unwrap_or_else(|error| panic!("apply_confidential_redaction failed: {error}"));
        // Confirm redacted output re-parses cleanly.
        let _ = parse_program(&redacted_frasm).unwrap_or_else(|error| {
            panic!("redacted .frasm failed parse_program:\n{error}\n---\n{redacted_frasm}")
        });

        totals.add(&inventory);

        let emitted_protocols = program.emitted_protocols();
        let unique_keywords: BTreeSet<String> = emitted_protocols
            .iter()
            .map(|protocol| protocol_meta(*protocol).keyword.to_string())
            .collect();
        let frame_tuples: Vec<(Vec<u8>, u64)> = compiled_frames
            .iter()
            .map(|frame| (frame.data.clone(), frame.timestamp_ns))
            .collect();
        let packet_ladder = format_packet_ladder(&frame_tuples, &emitted_protocols);
        let first_frame_hex = encode_first_frame_hex(&compiled_frames[0].data);

        let index = all_records.len();
        let (split, id) = if index < DECOMPILE_TRAIN_COUNT {
            ("train".to_string(), format!("dec_train_{:05}", index + 1))
        } else {
            (
                "test".to_string(),
                format!("dec_test_{:05}", index - DECOMPILE_TRAIN_COUNT + 1),
            )
        };

        all_records.push(DecompileRecord {
            id,
            split,
            instruction,
            first_frame_hex,
            packet_count: compiled_frames.len(),
            packet_ladder,
            reversed_frasm: reverse_output.frasm,
            confidential_counts: inventory,
            redacted_frasm,
            protocols: unique_keywords.into_iter().collect(),
        });
    }

    let test_records = all_records.split_off(DECOMPILE_TRAIN_COUNT);
    (all_records, test_records, totals)
}

/// Builds a verified `(error_category, chosen, rejected, prompt)` tuple for Dataset 3.
fn build_dpo_pair(rng: &mut DeterministicRng, sequence: usize) -> (String, String, String, String) {
    let (host_a, host_b) = *rng.choose(HOST_PAIRS);
    let (ip_a, ip_b) = next_ipv4_pair(rng, sequence + 60_000);
    let (ip6_a, ip6_b) = next_ipv6_pair(rng, sequence + 60_000);
    let (mac_a, mac_b) = next_mac_pair(rng, sequence + 60_000);
    let domain = *rng.choose(INTERNAL_DOMAINS);
    let path = *rng.choose(WEB_PATHS);
    let vlan_id = 10 + (sequence % 3000);
    let inner_vlan = 100 + (sequence % 2000);
    let port = 80 + (sequence % 5000);
    let txid = 0x3000u16.wrapping_add((sequence * 7) as u16);
    let wait_ms = 1 + (sequence % 30);

    match sequence % 15 {
        0 => (
            "uppercase_keywords".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn dstport {port}\n}}"),
            format!("HOST {host_a} {{ ip {ip_a} }}\nHOST {host_b} {{ ip {ip_b} }}\nCOMPILE {{\n    {host_a} -> {host_b} TCP SYN dstport {port}\n}}"),
            "Fix the uppercase keywords in this FrameAssembly (.frasm) program so it compiles.".to_string(),
        ),
        1 => (
            "snake_or_kebab_builtins".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} qinq {vlan_id} innervlan {inner_vlan} icmp echorequest\n}}"),
            if sequence.is_multiple_of(2) {
                format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} qinq {vlan_id} inner_vlan {inner_vlan} icmp echo_request\n}}")
            } else {
                format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} qinq {vlan_id} inner-vlan {inner_vlan} icmp echo-request\n}}")
            },
            "Repair the snake_case/kebab-case built-in keywords in this .frasm program.".to_string(),
        ),
        2 => (
            "loop_instead_of_repeat".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    repeat {} {{\n        {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    }}\n}}", 2 + (sequence % 5)),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    loop {} {{\n        {host_a} -> {host_b} icmp echorequest wait {wait_ms}ms\n    }}\n}}", 2 + (sequence % 5)),
            "Fix the invalid loop construct in this FrameAssembly (.frasm) specification.".to_string(),
        ),
        3 => (
            "foreign_comments".to_string(),
            format!("// probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}"),
            if sequence.is_multiple_of(2) {
                format!("# probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}")
            } else {
                format!("; probe traffic\nhost {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} dns query txid 0x{txid:04x} qname \"{domain}\"\n}}")
            },
            "Convert the invalid comment syntax in this .frasm file to valid FrameAssembly syntax.".to_string(),
        ),
        4 => (
            "assignment_punctuation".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn dstport {port} ttl 64\n}}"),
            if sequence.is_multiple_of(2) {
                format!("host {host_a} {{ ip = {ip_a} }}\nhost {host_b} {{ ip = {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn dstport = {port} ttl = 64;\n}}")
            } else {
                format!("host {host_a} {{ ip: {ip_a} }}\nhost {host_b} {{ ip: {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn dstport: {port} ttl: 64\n}}")
            },
            "Remove invalid assignment punctuation from this .frasm program so it parses cleanly.".to_string(),
        ),
        5 => (
            "single_quotes".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} http get uri \"{path}\" hosthdr \"web.{domain}\"\n}}"),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} http get uri '{path}' hosthdr 'web.{domain}'\n}}"),
            "Fix the string quoting error in this FrameAssembly (.frasm) HTTP request.".to_string(),
        ),
        6 => (
            "unparameterized_flow".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ping_flow(a, b) {{\n    a -> b icmp echorequest\n}}\ncompile {{\n    ping_flow({host_a}, {host_b})\n}}"),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow ping_flow {{\n    {host_a} -> {host_b} icmp echorequest\n}}\ncompile {{\n    ping_flow\n}}"),
            "Add the required flow parameter list to repair this .frasm program.".to_string(),
        ),
        7 => (
            "missing_compile".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow check_flow(a, b) {{\n    a -> b udp dstport {port}\n}}\ncompile {{\n    check_flow({host_a}, {host_b})\n}}"),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\nflow check_flow(a, b) {{\n    a -> b udp dstport {port}\n}}"),
            "Fix the missing execution block in this FrameAssembly (.frasm) program.".to_string(),
        ),
        8 => (
            "modifier_typos".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn srcport {} dstport {port} ttl 64\n}}", 40000 + (sequence % 10000)),
            match sequence % 3 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn sport {} dport {port} ttl 64\n}}", 40000 + (sequence % 10000)),
                1 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn srcport {} dstport {port} hoplimit 64\n}}", 40000 + (sequence % 10000)),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp ack 100 dstport {port}\n}}"),
            },
            "Correct the invalid modifier names in this .frasm packet statement.".to_string(),
        ),
        9 => (
            "cross_protocol_modifiers".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} udp dstport {port}\n}}"),
            match sequence % 3 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} udp syn dstport {port}\n}}"),
                1 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} udp mss 1460 dstport {port}\n}}"),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} icmp dstport {port}\n}}"),
            },
            "Remove the invalid cross-protocol modifier from this FrameAssembly (.frasm) statement.".to_string(),
        ),
        10 => (
            "mixed_address_families".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} icmp echorequest\n}}"),
            match sequence % 3 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip6_b} }}\ncompile {{\n    {host_a} -> {host_b} icmp echorequest\n}}"),
                1 => format!("host {host_a} {{ ip {ip6_a} }}\nhost {host_b} {{ ip {ip6_b} }}\ncompile {{\n    {host_a} -> {host_b} igmp query\n}}"),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} ndp neighborsolicit\n}}"),
            },
            "Fix the IPv4/IPv6 address family mismatch in this FrameAssembly (.frasm) program.".to_string(),
        ),
        11 => (
            "out_of_range_numeric".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} vlan {vlan_id} dscp 46 dstport {port} udp\n}}"),
            match sequence % 4 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} vlan {} udp\n}}", 4096 + (sequence % 900)),
                1 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} dscp {} udp\n}}", 64 + (sequence % 40)),
                2 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} ttl {} udp\n}}", 256 + (sequence % 200)),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} udp dstport {}\n}}", 65536 + (sequence % 5000)),
            },
            "Fix the out-of-range numeric header field in this FrameAssembly (.frasm) program.".to_string(),
        ),
        12 => (
            "snmp_version_violations".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} snmp3 trap user \"netmon{}\" engineid \"80001f8880{:06x}\" auth sha256 \"AuthPass1234\" priv aes \"PrivPass1234\" oid 1.3.6.1.6.3.1.1.5.3\n}}", sequence % 90, sequence & 0xFF_FFFF),
            match sequence % 3 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} snmp3 trap community \"public{}\" oid 1.3.6.1.6.3.1.1.5.3\n}}", sequence % 90),
                1 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} snmp2 trap auth sha256 \"AuthPass1234\" oid 1.3.6.1.6.3.1.1.5.3\n}}"),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} snmp1 get user \"netmon{}\" oid 1.3.6.1\n}}", sequence % 90),
            },
            "Resolve the SNMP version modifier mismatch in this FrameAssembly (.frasm) program.".to_string(),
        ),
        13 => (
            "foreign_fasm".to_string(),
            format!("host {host_a} {{ ip {ip_a} mac {mac_a} }}\nhost {host_b} {{ ip {ip_b} mac {mac_b} }}\ncompile {{\n    {host_a} -> {host_b} icmp echorequest comment \"replacement for foreign .fasm\"\n}}"),
            if sequence.is_multiple_of(2) {
                format!("; x86 Flat Assembler sample {sequence}\nformat PE GUI 4.0\nentry start\nsection '.text' code readable executable\nstart:\n    ret")
            } else {
                format!("# FPGA FASM bitstream {sequence}\nCLBLL_L_X12Y{}.SLICEL_X0.ALUT.INIT[31:0] = 32'h00000001\nIOB_X0Y1.ENABLE 1", sequence % 80)
            },
            "Replace this foreign .fasm assembly/bitstream file with a valid FrameAssembly (.frasm) network packet program.".to_string(),
        ),
        _ => (
            "bad_arrow_cidr_or_brackets".to_string(),
            format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp syn ack dstport {port}\n}}"),
            match sequence % 3 {
                0 => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} --> {host_b} tcp syn ack dstport {port}\n}}"),
                1 => format!("host {host_a} {{ ip {ip_a}/24 }}\nhost {host_b} {{ ip {ip_b}/24 }}\ncompile {{\n    {host_a} -> {host_b} tcp syn ack dstport {port}\n}}"),
                _ => format!("host {host_a} {{ ip {ip_a} }}\nhost {host_b} {{ ip {ip_b} }}\ncompile {{\n    {host_a} -> {host_b} tcp [syn ack] dstport {port}\n}}"),
            },
            "Fix the invalid arrow, CIDR notation, or bracket syntax in this .frasm program.".to_string(),
        ),
    }
}

/// Generates Dataset 3 (`compiler_dpo_repair`: `2,025` train / `225` test).
fn generate_dpo_repair(rng: &mut DeterministicRng) -> (Vec<DpoRepairRecord>, Vec<DpoRepairRecord>) {
    let total_needed = DPO_TRAIN_COUNT + DPO_TEST_COUNT;
    let mut all_records = Vec::with_capacity(total_needed);
    let mut seen_pairs = HashSet::with_capacity(total_needed);
    let mut sequence = 0usize;

    while all_records.len() < total_needed {
        sequence += 1;
        let (error_category, chosen, rejected, task_prompt) = build_dpo_pair(rng, sequence);
        if !seen_pairs.insert((chosen.clone(), rejected.clone())) {
            continue;
        }
        let chosen_artifact = verify_and_compile(&chosen);
        let compiler_diagnostic = parse_program(&rejected)
            .and_then(|program| validate_semantics(&program, &rejected))
            .expect_err("rejected DPO snippet must fail parse_program or validate_semantics");
        let compiler_error = compiler_diagnostic.to_string();
        let compiler_help = compiler_diagnostic
            .help()
            .map(|help| help.to_string())
            .unwrap_or_default();

        let prompt = format!(
            "{task_prompt}\n\nFailing .frasm:\n{rejected}\n\nCompiler error:\n{compiler_error}"
        );
        let index = all_records.len();
        let (split, id) = if index < DPO_TRAIN_COUNT {
            ("train".to_string(), format!("dpo_train_{:05}", index + 1))
        } else {
            (
                "test".to_string(),
                format!("dpo_test_{:05}", index - DPO_TRAIN_COUNT + 1),
            )
        };

        all_records.push(DpoRepairRecord {
            id,
            split,
            prompt,
            chosen,
            rejected,
            error_category,
            compiler_error,
            compiler_help,
            protocols: chosen_artifact.protocols,
        });
    }

    let test_records = all_records.split_off(DPO_TRAIN_COUNT);
    (all_records, test_records)
}

/// Generates Dataset 4 (`eval_benchmark`: `350` held-out tasks disjoint from `text_to_frasm`).
fn generate_eval_benchmark(
    rng: &mut DeterministicRng,
    seen_frasm: &mut HashSet<String>,
) -> Vec<EvalBenchmarkRecord> {
    let mut records = Vec::with_capacity(EVAL_BENCHMARK_COUNT);
    let mut sequence = 0usize;

    // Step 1: cover every single one of the 206 native protocols at least once.
    for (index, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let mut inserted = false;
        while !inserted {
            sequence += 1;
            let style = Some((index * 3 + 2) % 12);
            let (prompt, reference_frasm) =
                build_single_protocol_example(meta, rng, sequence + 100_000, true, style);
            if seen_frasm.insert(reference_frasm.clone()) {
                let artifact = verify_and_compile(&reference_frasm);
                let difficulty = match meta.layer {
                    OsiLayer::L2 | OsiLayer::L4 => "easy",
                    OsiLayer::L3 => "medium",
                    OsiLayer::L7 => {
                        if matches!(
                            meta.transport,
                            TransportClass::L7Sctp | TransportClass::L7DualTcpUdp
                        ) {
                            "hard"
                        } else {
                            "medium"
                        }
                    }
                };
                records.push(EvalBenchmarkRecord {
                    id: format!("eval_{:03}", records.len() + 1),
                    category: format!(
                        "single_protocol_{}",
                        meta.layer.as_str().to_ascii_lowercase()
                    ),
                    difficulty: difficulty.to_string(),
                    prompt,
                    expected_protocols: artifact.protocols,
                    min_packets: artifact.packet_count,
                    reference_frasm,
                    reference_packet_ladder: artifact.packet_ladder,
                });
                inserted = true;
            }
        }
    }

    // Step 2: add 144 harder held-out multi-protocol, QoS, transport-override, and fault-injection tasks.
    while records.len() < EVAL_BENCHMARK_COUNT {
        sequence += 1;
        let (category, prompt, reference_frasm) =
            build_multi_protocol_example(rng, sequence + 200_000, true);
        if seen_frasm.insert(reference_frasm.clone()) {
            let artifact = verify_and_compile(&reference_frasm);
            let difficulty = if records.len() % 3 == 0 {
                "hard"
            } else {
                "medium"
            };
            records.push(EvalBenchmarkRecord {
                id: format!("eval_{:03}", records.len() + 1),
                category,
                difficulty: difficulty.to_string(),
                prompt,
                expected_protocols: artifact.protocols,
                min_packets: artifact.packet_count,
                reference_frasm,
                reference_packet_ladder: artifact.packet_ladder,
            });
        }
    }

    records
}

/// Writes `content` to `file_path` (creating parent directories) and returns [`SplitMetrics`].
fn write_split_file(
    datasets_root: &Path,
    config_name: &str,
    split_name: &str,
    relative_path: &str,
    num_examples: usize,
    content: &str,
) -> SplitMetrics {
    let full_path = datasets_root.join(relative_path);
    if let Some(parent) = full_path.parent() {
        fs::create_dir_all(parent).expect("create split parent directory");
    }
    let bytes = content.as_bytes();
    fs::write(&full_path, bytes).expect("write JSONL split file");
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
        output.push('{');
        output.push_str("\"id\":");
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
        output.push_str("}\n");
    }
    output
}

/// Serializes `pcap_decompile_and_redact` records to JSONL format.
fn serialize_decompile_jsonl(records: &[DecompileRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_400);
    for record in records {
        output.push('{');
        output.push_str("\"id\":");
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
        output.push_str("}\n");
    }
    output
}

/// Serializes `compiler_dpo_repair` records to JSONL format.
fn serialize_dpo_jsonl(records: &[DpoRepairRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 1_000);
    for record in records {
        output.push('{');
        output.push_str("\"id\":");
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

/// Serializes `eval_benchmark` records to JSONL format.
fn serialize_eval_jsonl(records: &[EvalBenchmarkRecord]) -> String {
    let mut output = String::with_capacity(records.len() * 900);
    for record in records {
        output.push('{');
        output.push_str("\"id\":");
        push_json_string(&mut output, &record.id);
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
    fs::create_dir_all(datasets_root.join("grammars")).expect("create datasets/grammars");
    fs::copy(repo_root.join("LICENSE"), datasets_root.join("LICENSE"))
        .expect("copy LICENSE into datasets/");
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
        .expect("metrics entry present")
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
    let file_sets = r#"    {
      "@type": "cr:FileSet",
      "@id": "text_to_frasm_files",
      "name": "text_to_frasm_files",
      "description": "All train and test JSONL splits for the text_to_frasm configuration.",
      "encodingFormat": "application/jsonlines",
      "includes": "data/text_to_frasm/*.jsonl"
    },
    {
      "@type": "cr:FileSet",
      "@id": "pcap_decompile_and_redact_files",
      "name": "pcap_decompile_and_redact_files",
      "description": "All train and test JSONL splits for the pcap_decompile_and_redact configuration.",
      "encodingFormat": "application/jsonlines",
      "includes": "data/pcap_decompile_and_redact/*.jsonl"
    },
    {
      "@type": "cr:FileSet",
      "@id": "compiler_dpo_repair_files",
      "name": "compiler_dpo_repair_files",
      "description": "All train and test JSONL splits for the compiler_dpo_repair configuration.",
      "encodingFormat": "application/jsonlines",
      "includes": "data/compiler_dpo_repair/*.jsonl"
    }"#;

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
  "description": "Compiler-verified text-to-.frasm generation, PCAPNG decompilation and five-category confidential redaction, DPO compiler repair pairs, and FrameAssembly-Eval benchmark tasks covering all 206 native L2-L7 protocols in FrameAssembly v{DATASET_VERSION}.",
  "version": "{DATASET_VERSION}",
  "datePublished": "{RELEASE_DATE}",
  "license": "https://opensource.org/licenses/MIT",
  "url": "https://huggingface.co/datasets/{HF_REPO_ID}",
  "sameAs": "https://frameassembly-lang.dev/",
  "creator": {{
    "@type": "Person",
    "name": "Steve Winschel"
  }},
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
      "description": "Unique practitioner prompts paired with compiler-verified .frasm programs, packet ladders, and capped first-frame hex across all 206 native L2-L7 protocols.",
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
        {{ "@type": "cr:Field", "@id": "text_to_frasm/first_frame_hex", "name": "first_frame_hex", "dataType": "sc:Text", "source": {{ "fileSet": {{ "@id": "text_to_frasm_files" }}, "extract": {{ "column": "first_frame_hex" }} }} }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "pcap_decompile_and_redact",
      "name": "pcap_decompile_and_redact",
      "description": "Synthetic PCAPNG captures reversed into canonical .frasm, inventoried across five confidentiality categories, and deterministically redacted.",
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
        {{ "@type": "cr:Field", "@id": "pcap_decompile_and_redact/protocols", "name": "protocols", "dataType": "sc:Text", "repeated": true, "source": {{ "fileSet": {{ "@id": "pcap_decompile_and_redact_files" }}, "extract": {{ "column": "protocols" }} }} }}
      ]
    }},
    {{
      "@type": "cr:RecordSet",
      "@id": "compiler_dpo_repair",
      "name": "compiler_dpo_repair",
      "description": "Preference pairs linking valid chosen .frasm programs to genuinely failing rejected .frasm snippets with compiler error text and miette help hints.",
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
      "@id": "eval_benchmark",
      "name": "eval_benchmark",
      "description": "Held-out FrameAssembly-Eval test tasks covering all 206 native protocols and multi-protocol workflows.",
      "field": [
        {{ "@type": "cr:Field", "@id": "eval_benchmark/id", "name": "id", "dataType": "sc:Text", "source": {{ "fileObject": {{ "@id": "eval_benchmark_test_file" }}, "extract": {{ "column": "id" }} }} }},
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
  "subtitle": "Compiler-verified .frasm, PCAPNG redaction, DPO repair, and eval data",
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
    "wireshark",
    "code generation",
    "nlp"
  ],
  "resources": [
    {{
      "path": "data/text_to_frasm/train.jsonl",
      "description": "Training split of unique prompt-to-.frasm examples covering all 206 native L2-L7 protocols."
    }},
    {{
      "path": "data/text_to_frasm/test.jsonl",
      "description": "Test split of unique prompt-to-.frasm examples covering all 206 native L2-L7 protocols."
    }},
    {{
      "path": "data/pcap_decompile_and_redact/train.jsonl",
      "description": "Training split of synthetic PCAPNG captures decompiled and redacted across 5 confidentiality categories."
    }},
    {{
      "path": "data/pcap_decompile_and_redact/test.jsonl",
      "description": "Test split of synthetic PCAPNG captures decompiled and redacted across 5 confidentiality categories."
    }},
    {{
      "path": "data/compiler_dpo_repair/train.jsonl",
      "description": "Training split of valid chosen vs failing rejected .frasm compiler repair preference pairs."
    }},
    {{
      "path": "data/compiler_dpo_repair/test.jsonl",
      "description": "Test split of valid chosen vs failing rejected .frasm compiler repair preference pairs."
    }},
    {{
      "path": "data/eval_benchmark/test.jsonl",
      "description": "Held-out FrameAssembly-Eval test tasks covering all 206 protocols and multi-protocol flows."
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
  "description": "Deterministic, compiler-verified dataset for training and evaluating LLMs on FrameAssembly (.frasm) packet specifications, PCAPNG decompilation and five-category confidential redaction, DPO compiler repair pairs, and the held-out FrameAssembly-Eval benchmark across all 206 native L2-L7 protocols.",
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
    let eval_test = find_metrics(metrics, "eval_benchmark", "test");

    let t2f_bytes = t2f_train.num_bytes + t2f_test.num_bytes;
    let dec_bytes = dec_train.num_bytes + dec_test.num_bytes;
    let dpo_bytes = dpo_train.num_bytes + dpo_test.num_bytes;
    let eval_bytes = eval_test.num_bytes;
    let total_records = t2f_train.num_examples
        + t2f_test.num_examples
        + dec_train.num_examples
        + dec_test.num_examples
        + dpo_train.num_examples
        + dpo_test.num_examples
        + eval_test.num_examples;
    let total_bytes = t2f_bytes + dec_bytes + dpo_bytes + eval_bytes;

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
        num_bytes: {eval_bytes}
        num_examples: {eval_n}
    download_size: {eval_bytes}
    dataset_size: {eval_bytes}
---

# FrameAssembly AI Dataset (`v{DATASET_VERSION}`)

[**Website & Browser Playground**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**206-Protocol Docs**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**LLM Prompt Bundle (`llms-full.txt`)**](https://frameassembly-lang.dev/llms-full.txt) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly) • [**Crates.io**](https://crates.io/crates/frameassembly)

Compiler-verified synthetic dataset for networking and cybersecurity practitioners training or
evaluating LLMs on [FrameAssembly](https://frameassembly-lang.dev/) (`.frasm`,
`text/vnd.frameassembly`) across all **206 native Layer 2 through Layer 7 protocols** (`34` L2 /
`39` L3 / `5` L4 / `128` L7). Every valid `.frasm` example is parsed, semantically validated, and
compiled offline by FrameAssembly `v{DATASET_VERSION}`; every `rejected` DPO snippet genuinely
fails compilation with real `miette` diagnostics.

## Split Summary (`{total_records}` records, `{total_bytes}` bytes JSONL)

| Config | Split | Examples | Bytes | File |
| :--- | :--- | ---: | ---: | :--- |
| `text_to_frasm` (default) | `train` | {t2f_train_n} | {t2f_train_bytes} | `data/text_to_frasm/train.jsonl` |
| `text_to_frasm` | `test` | {t2f_test_n} | {t2f_test_bytes} | `data/text_to_frasm/test.jsonl` |
| `pcap_decompile_and_redact` | `train` | {dec_train_n} | {dec_train_bytes} | `data/pcap_decompile_and_redact/train.jsonl` |
| `pcap_decompile_and_redact` | `test` | {dec_test_n} | {dec_test_bytes} | `data/pcap_decompile_and_redact/test.jsonl` |
| `compiler_dpo_repair` | `train` | {dpo_train_n} | {dpo_train_bytes} | `data/compiler_dpo_repair/train.jsonl` |
| `compiler_dpo_repair` | `test` | {dpo_test_n} | {dpo_test_bytes} | `data/compiler_dpo_repair/test.jsonl` |
| `eval_benchmark` | `test` | {eval_n} | {eval_bytes} | `data/eval_benchmark/test.jsonl` |

## Loading with Hugging Face `datasets`

```python
from datasets import load_dataset

# Default configuration: text_to_frasm
text_ds = load_dataset("{HF_REPO_ID}", "text_to_frasm")
print(text_ds["train"][0]["frasm"])

# PCAPNG decompilation and 5-category confidentiality redaction
redact_ds = load_dataset("{HF_REPO_ID}", "pcap_decompile_and_redact")

# DPO compiler repair pairs (chosen vs. rejected + miette diagnostics)
dpo_ds = load_dataset("{HF_REPO_ID}", "compiler_dpo_repair")

# Held-out FrameAssembly-Eval benchmark (all 206 protocols + multi-protocol flows)
eval_ds = load_dataset("{HF_REPO_ID}", "eval_benchmark", split="test")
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
host sensor {{ ip 192.0.2.10 mac 00:50:56:00:01:02 }}
host nms    {{ ip 192.0.2.50 mac 00:50:56:00:01:50 }}

compile {{
    sensor -> nms snmp2 trap community "ops" varbind 1.3.6.1.6.3.1.1.4.1.0 oidval 1.3.6.1.6.3.1.1.5.3 wait 5ms
    sensor -> nms syslog severity 3 facility 16 msg "uplink ge-0/0/1 down"
}}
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
@dataset{{winschel2026frameassembly,
  author    = {{Winschel, Steve}},
  title     = {{FrameAssembly AI Dataset}},
  version   = {{{DATASET_VERSION}}},
  year      = {{2026}},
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
        eval_n = eval_test.num_examples,
    )
}

/// Resolves the repository root from `CARGO_MANIFEST_DIR`.
fn resolve_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("contrib/datasets sits two levels below repository root")
        .to_path_buf()
}

/// Entry point generating all four JSONL datasets and exact-metrics metadata under `datasets/`.
fn main() {
    let repo_root = resolve_repo_root();
    let datasets_root = repo_root.join("datasets");
    if datasets_root.exists() {
        fs::remove_dir_all(&datasets_root).expect("clean existing datasets/ output root");
    }
    fs::create_dir_all(datasets_root.join("data")).expect("create datasets/data directory");

    let mut rng = DeterministicRng::new(GENERATOR_SEED);
    let mut seen_frasm = HashSet::new();

    let (mut t2f_train, mut t2f_test) = generate_text_to_frasm(&mut rng, &mut seen_frasm);
    let eval_records = generate_eval_benchmark(&mut rng, &mut seen_frasm);
    rng.shuffle(&mut t2f_train);
    rng.shuffle(&mut t2f_test);

    let (dec_train, dec_test, confidential_totals) = generate_decompile_and_redact(&mut rng);
    let (dpo_train, dpo_test) = generate_dpo_repair(&mut rng);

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
            "eval_benchmark",
            "test",
            "data/eval_benchmark/test.jsonl",
            eval_records.len(),
            &serialize_eval_jsonl(&eval_records),
        ),
    ];

    copy_static_assets(&repo_root, &datasets_root);
    fs::write(
        datasets_root.join("README.md"),
        build_dataset_card(&metrics),
    )
    .expect("write datasets/README.md");
    fs::write(
        datasets_root.join("croissant.json"),
        build_croissant_json(&metrics),
    )
    .expect("write datasets/croissant.json");
    fs::write(
        datasets_root.join("dataset-metadata.json"),
        build_kaggle_metadata(),
    )
    .expect("write datasets/dataset-metadata.json");
    fs::write(datasets_root.join(".zenodo.json"), build_zenodo_metadata())
        .expect("write datasets/.zenodo.json");
    fs::write(datasets_root.join("CITATION.cff"), build_citation_cff())
        .expect("write datasets/CITATION.cff");

    let total_records: usize = metrics.iter().map(|entry| entry.num_examples).sum();
    let total_jsonl_bytes: u64 = metrics.iter().map(|entry| entry.num_bytes).sum();
    println!("Generated {total_records} records ({total_jsonl_bytes} JSONL bytes):");
    for entry in &metrics {
        println!(
            "  {} => {} examples, {} bytes, sha256={}",
            entry.relative_path, entry.num_examples, entry.num_bytes, entry.sha256
        );
    }
    println!(
        "Confidential hits across pcap_decompile_and_redact: ip={}, mac_l2={}, names_ids={}, credentials={}, payloads_bodies={}",
        confidential_totals.ip_total,
        confidential_totals.mac_and_l2_total,
        confidential_totals.names_and_ids_total,
        confidential_totals.credentials_total,
        confidential_totals.payloads_and_bodies_total
    );
}
