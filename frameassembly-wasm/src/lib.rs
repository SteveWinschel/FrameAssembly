//! WebAssembly bindings, PCAP/PCAPNG-to-`.frasm` decompiler, frame inspector, symbol analyzer,
//! multi-module virtual project loader, and UTF-16 IDE diagnostics for the FrameAssembly (`.frasm`)
//! network packet synthesis compiler.
//!
//! This crate exposes `validate_frasm` (`validateFrasm`), `validate_frasm_project`
//! (`validateFrasmProject`), `inspect_frasm` (`inspectFrasm`), `inspect_frasm_paged`
//! (`inspectFrasmPaged`), `compile_frasm_to_pcap` (`compileFrasmToPcap`),
//! `compile_frasm_to_pcap_with_seed` (`compileFrasmToPcapWithSeed`), `compile_frasm_to_pcapng`
//! (`compileFrasm`), `compile_frasm_with_seed` (`compileFrasmWithSeed`),
//! `compile_frasm_project_to_pcapng` (`compileFrasmProjectToPcapng`),
//! `compile_frasm_project_to_pcap` (`compileFrasmProjectToPcap`), `reverse_pcap` (`reversePcap`),
//! `analyzeFrasmSymbols`, and `getFrasmLanguageData` to browser environments, VS Code Desktop and
//! Web extensions, Node.js test harnesses, and web-based code editors via `wasm-bindgen`.
//!
//! It compiles `.frasm` specifications across all 1,175 native Layer 2 through Layer 7 protocols
//! (`221` L2, `138` L3, `8` L4, `808` L7) into classic `.pcap` and nanosecond-resolution `PCAPNG`
//! byte arrays (`Uint8Array`), retains browser safety guardrails ([`CompileLimits::WASM`],
//! [`MAX_WASM_SOURCE_BYTES`], and [`MAX_WASM_PCAP_BYTES`]), surfaces compiler warnings without
//! blocking compilation, supports lazy paged frame previews, resolves flat virtual `import` maps
//! via [`frameassembly::linker::load_virtual_project`], and maps diagnostic byte spans (including
//! LF, CRLF, and bare CR line breaks) into zero-based UTF-16 line and column coordinates.

use core::net::IpAddr;
use std::collections::BTreeMap;

use frameassembly::ast::TransportProto;
use frameassembly::ast::registry::{
    ALL_PROTOCOLS, SNMP_VALUE_KEYWORDS, STRUCTURAL_KEYWORDS, TIME_UNITS, TransportClass,
    UNIVERSAL_MODIFIERS,
};
use frameassembly::backend::{
    CompileOptions, CompiledFrame, FrameSink, compile_program_with_options,
    stream_program_with_sink,
};
use frameassembly::error::{CompilerError, CompilerWarning};
use frameassembly::inspect::summarize_frame_with_linktype;
use frameassembly::linker::{PRELUDE_FLOW_METADATA, load_virtual_project};
use frameassembly::parser::{CompileLimits, parse_program};
use frameassembly::pcap::{
    serialize_classic_pcap_with_linktypes, serialize_pcapng, serialize_pcapng_with_linktypes,
};
use frameassembly::reverse::{ReverseOutput, reverse_pcap_bytes};
use miette::Diagnostic;
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Maximum `.frasm` source length accepted by WebAssembly entry points (`4 MiB`).
pub const MAX_WASM_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `.pcap` / `.pcapng` capture length accepted by WebAssembly reverse entry points (`64 MiB`).
pub const MAX_WASM_PCAP_BYTES: usize = 64 * 1024 * 1024;

/// Lowercase hexadecimal nibble lookup table for zero-fmt packet hex serialization.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Custom TypeScript interface definitions appended to the generated `.d.ts` bindings.
#[wasm_bindgen(typescript_custom_section)]
const TS_APPEND_CONTENT: &'static str = r#"
export interface IdeDiagnostic {
    start_line: number;
    start_col: number;
    end_line: number;
    end_col: number;
    severity: "error" | "warning";
    file?: string;
    message: string;
    help?: string;
}

export interface PagedPacketPreviews {
    totalPackets: number;
    previews: PacketPreview[];
}

export interface IdeRange {
    startLine: number;
    startCol: number;
    endLine: number;
    endCol: number;
}

export interface IdeHostSymbol {
    name: string;
    ip?: string;
    mac?: string;
    derivedMac: string;
    range: IdeRange;
    selectionRange: IdeRange;
}

export interface IdeParamSymbol {
    name: string;
    selectionRange: IdeRange;
}

export interface IdeFlowSymbol {
    name: string;
    params: IdeParamSymbol[];
    range: IdeRange;
    selectionRange: IdeRange;
}

export interface IdeBlockSymbol {
    range: IdeRange;
    selectionRange: IdeRange;
}

export interface IdeSymbolAnalysis {
    hosts: IdeHostSymbol[];
    flows: IdeFlowSymbol[];
    capture?: IdeBlockSymbol;
}

export interface IdePreludeFlowInfo {
    name: string;
    module: string;
    signature: string;
    summary: string;
}

export interface IdeProtocolInfo {
    keyword: string;
    displayLabel: string;
    layer: string;
    defaultTransport: string;
    defaultPort?: number;
    requiresIp: boolean;
    transports: string[];
    modifiers: string[];
}

export interface IdeLanguageData {
    protocols: IdeProtocolInfo[];
    preludeFlows: IdePreludeFlowInfo[];
    universalModifiers: string[];
    structuralKeywords: string[];
    timeUnits: string[];
    snmpValueKeywords: string[];
}

export interface PacketPreview {
    index: number;
    timestamp_ms: number;
    length: number;
    hex: string;
    source_dest: string;
    protocol: string;
    summary: string;
}

export interface ReversePcapResult {
    success: boolean;
    frasm: string;
    packetCount: number;
    hostCount: number;
    warnings: string[];
}

export type ReverseJsResult = ReversePcapResult;

export interface ReversePcapError {
    success: boolean;
    error: string;
    message: string;
}
"#;

/// Zero-based UTF-16 source range diagnostic and remediation hint for browser and IDE code editors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdeDiagnostic {
    /// Zero-based starting line index.
    pub start_line: u32,
    /// Zero-based starting UTF-16 column offset.
    pub start_col: u32,
    /// Zero-based ending line index.
    pub end_line: u32,
    /// Zero-based ending UTF-16 column offset.
    pub end_col: u32,
    /// Diagnostic severity (`"error"` or `"warning"`).
    pub severity: String,
    /// Optional originating file path for multi-file virtual project diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Primary diagnostic message.
    pub message: String,
    /// Optional plain-English remediation hint (including keyword typo quick-fix hints).
    pub help: Option<String>,
}

/// Paginated packet preview slice returned by [`inspect_frasm_paged_data`] with lazy hex formatting.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PagedPacketPreviews {
    /// Total number of frames synthesized for the full program.
    pub total_packets: usize,
    /// Packet previews formatted strictly for the requested `[offset, offset + limit)` window.
    pub previews: Vec<PacketPreview>,
}

/// Zero-based UTF-16 source span used for IDE document symbols and go-to-definition targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeRange {
    /// Zero-based starting line index.
    pub start_line: u32,
    /// Zero-based starting UTF-16 column offset.
    pub start_col: u32,
    /// Zero-based ending line index.
    pub end_line: u32,
    /// Zero-based ending UTF-16 column offset.
    pub end_col: u32,
}

/// Fault-tolerant `host` declaration metadata extracted for IDE outline, hover, and go-to-definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeHostSymbol {
    /// Declared host identifier.
    pub name: String,
    /// Optional explicit IPv4 or IPv6 address literal.
    pub ip: Option<String>,
    /// Optional explicit Ethernet MAC address literal.
    pub mac: Option<String>,
    /// Effective MAC address (explicit `mac`, multicast RFC 1112/2464 MAC, or 1-based default MAC).
    pub derived_mac: String,
    /// Full `host <name> { ... }` block UTF-16 span (guaranteed to enclose `selection_range`).
    pub range: IdeRange,
    /// UTF-16 span of the `<name>` identifier token.
    pub selection_range: IdeRange,
}

/// Parameter identifier and UTF-16 span inside a `flow <name>(...)` header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeParamSymbol {
    /// Parameter identifier text.
    pub name: String,
    /// UTF-16 span of the parameter identifier token.
    pub selection_range: IdeRange,
}

/// Fault-tolerant `flow` declaration metadata extracted for IDE outline, hover, and go-to-definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeFlowSymbol {
    /// Declared flow identifier.
    pub name: String,
    /// Ordered parameter symbols declared inside `flow <name>(...)`.
    pub params: Vec<IdeParamSymbol>,
    /// Full `flow <name>(...) { ... }` block UTF-16 span (guaranteed to enclose `selection_range`).
    pub range: IdeRange,
    /// UTF-16 span of the `<name>` identifier token.
    pub selection_range: IdeRange,
}

/// UTF-16 span metadata for the top-level `capture { ... }` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeBlockSymbol {
    /// Full `capture { ... }` block UTF-16 span.
    pub range: IdeRange,
    /// UTF-16 span of the `capture` keyword token.
    pub selection_range: IdeRange,
}

/// Combined symbol table returned by `analyzeFrasmSymbols` for a `.frasm` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeSymbolAnalysis {
    /// Declared `host` symbols in source order.
    pub hosts: Vec<IdeHostSymbol>,
    /// Declared `flow` symbols in source order.
    pub flows: Vec<IdeFlowSymbol>,
    /// Optional `capture` block symbol.
    pub capture: Option<IdeBlockSymbol>,
}

/// Metadata descriptor for an automatic lazy standard-library prelude flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdePreludeFlowInfo {
    /// Strictly lowercase reserved flow name (e.g. `"tcphandshake"`, `"ping"`, `"tcpreset"`).
    pub name: &'static str,
    /// Embedded module path under `stdlib/` (e.g. `"stdlib/tcp.frasm"`).
    pub module: &'static str,
    /// Full flow signature (e.g. `"tcphandshake(c, s, port sport, port dport)"`).
    pub signature: &'static str,
    /// Concise human-readable description for editor Hover and completion documentation.
    pub summary: &'static str,
}

/// Registry-backed protocol descriptor returned inside [`IdeLanguageData`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeProtocolInfo {
    /// Strictly lowercase `.frasm` protocol keyword.
    pub keyword: &'static str,
    /// Uppercase display protocol acronym (e.g. `"TLS"`, `"SNMP3"`, `"HTTP2"`).
    pub display_label: &'static str,
    /// OSI layer label (`"L2"`, `"L3"`, `"L4"`, or `"L7"`).
    pub layer: &'static str,
    /// Default carrier or encapsulation label (`"TCP"`, `"UDP"`, `"SCTP"`, `"IP"`, `"Ethernet"`).
    pub default_transport: &'static str,
    /// Default destination port when carried over a port-bearing L4 transport.
    pub default_port: Option<u16>,
    /// Whether endpoints require IP addresses by default.
    pub requires_ip: bool,
    /// Accepted `transport <proto>` override keywords for this protocol.
    pub transports: Vec<&'static str>,
    /// Protocol-scoped modifier keywords accepted on statements of this protocol.
    pub modifiers: &'static [&'static str],
}

/// Static registry metadata returned by `getFrasmLanguageData` for zero-drift IDE intelligence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeLanguageData {
    /// Metadata for all 1,175 built-in FrameAssembly protocols.
    pub protocols: Vec<IdeProtocolInfo>,
    /// Metadata for all 16 automatic lazy standard-library prelude flows.
    pub prelude_flows: Vec<IdePreludeFlowInfo>,
    /// Universal frame modifier keywords (`wait`, `vlan`, `dscp`, `ttl`, `srcport`, `dstport`, etc.).
    pub universal_modifiers: &'static [&'static str],
    /// Top-level structural keywords (`config`, `host`, `ip`, `mac`, `flow`, `capture`, `copies`, `iterations`, etc.).
    pub structural_keywords: &'static [&'static str],
    /// Duration unit suffixes (`ns`, `us`, `ms`, `s`, `m`).
    pub time_units: &'static [&'static str],
    /// SNMP `varbind`, `auth`, and `priv` value keywords.
    pub snmp_value_keywords: &'static [&'static str],
}

/// Summary metadata, protocol dissection, and hexadecimal wire dump for a synthesized Ethernet frame.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PacketPreview {
    /// One-based frame sequence index in the capture.
    pub index: usize,
    /// Relative frame timestamp in milliseconds from the first frame.
    pub timestamp_ms: f64,
    /// Total Ethernet frame length in bytes.
    pub length: usize,
    /// Space-delimited lowercase hexadecimal representation of the frame bytes.
    pub hex: String,
    /// Formatted `source -> destination` IPv4, IPv6, or MAC endpoint pair.
    pub source_dest: String,
    /// Dissected highest-layer protocol label (e.g. `DNS`, `SNMP`, `MODBUS`, `TCP`, `ARP`, `NGAP`).
    pub protocol: String,
    /// Human-readable Ethernet/VLAN/QinQ/MPLS/LLC/L3/L4/L7 frame summary string.
    pub summary: String,
}

/// Decompilation summary, warnings, and canonical `.frasm` code returned by [`reverse_pcap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReversePcapResult {
    /// Indicates that the binary capture was decompiled into `.frasm` code (`true`).
    pub success: bool,
    /// Generated canonical lowercase `.frasm` source code.
    pub frasm: String,
    /// Total number of packets reversed from the capture.
    pub packet_count: usize,
    /// Total number of `host1`, `host2`, ... definitions emitted in the `.frasm` program.
    pub host_count: usize,
    /// Non-fatal container or confidentiality step-down warnings emitted during reversal.
    pub warnings: Vec<String>,
}

impl From<ReverseOutput> for ReversePcapResult {
    /// Converts a core [`ReverseOutput`] into a [`ReversePcapResult`].
    fn from(reverse_output: ReverseOutput) -> Self {
        Self {
            success: true,
            frasm: reverse_output.frasm,
            packet_count: reverse_output.packet_count,
            host_count: reverse_output.host_count,
            warnings: reverse_output.warnings,
        }
    }
}

/// Borrowed wire-serialization view over [`ReverseOutput`] avoiding a duplicate `.frasm` heap clone
/// when crossing the JavaScript boundary.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReversePcapJsPayload<'a> {
    /// Indicates that decompilation succeeded (`true`).
    success: bool,
    /// Generated canonical lowercase `.frasm` source code.
    frasm: &'a str,
    /// Total number of packets reversed from the capture.
    packet_count: usize,
    /// Total number of `host1`, `host2`, ... definitions emitted in the `.frasm` program.
    host_count: usize,
    /// Non-fatal container or confidentiality step-down warnings emitted during reversal.
    warnings: &'a [String],
}

/// Type alias for [`ReversePcapResult`] returned to JavaScript callers by [`reverse_pcap`].
pub type ReverseJsResult = ReversePcapResult;

/// Structured error payload returned when binary `.pcap` or `.pcapng` decompilation fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReversePcapError {
    /// Indicates that decompilation failed (`false`).
    pub success: bool,
    /// Human-readable decompilation error description.
    pub error: String,
    /// Standard JavaScript `Error`-compatible message string.
    pub message: String,
}

impl ReversePcapError {
    /// Constructs a [`ReversePcapError`] with matching `error` and `message` strings.
    fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            success: false,
            error: message.clone(),
            message,
        }
    }
}

/// Serializes `value` into a plain JavaScript object/array using `serialize_maps_as_objects(true)`
/// so JS callers always receive plain objects rather than ES6 `Map` instances.
///
/// All serialized WASM payloads are statically typed structs/vectors without arbitrary user map
/// keys, avoiding prototype-pollution risks (`__proto__`/`constructor`) on plain JS objects.
fn serialize_to_js_object<T: Serialize>(value: &T) -> Result<JsValue, serde_wasm_bindgen::Error> {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    value.serialize(&serializer)
}

/// Formats `bytes` as a space-delimited lowercase hex string using a 16-byte nibble LUT.
fn format_hex_spaced(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let output_len = bytes.len() * 3 - 1;
    let mut hex_bytes = Vec::with_capacity(output_len);
    for (index, &byte) in bytes.iter().enumerate() {
        if index > 0 {
            hex_bytes.push(b' ');
        }
        hex_bytes.push(HEX_LOWER[(byte >> 4) as usize]);
        hex_bytes.push(HEX_LOWER[(byte & 0x0F) as usize]);
    }
    String::from_utf8(hex_bytes).unwrap_or_default()
}

/// Enforces [`MAX_WASM_SOURCE_BYTES`] on incoming `.frasm` source strings.
fn check_source_size(source: &str) -> Result<(), String> {
    if source.len() > MAX_WASM_SOURCE_BYTES {
        return Err(format!(
            "Source input ({} bytes) exceeds maximum supported WebAssembly size ({MAX_WASM_SOURCE_BYTES} bytes)",
            source.len()
        ));
    }
    Ok(())
}

/// Enforces [`MAX_WASM_SOURCE_BYTES`] across the entry file and all virtual imported files combined.
fn check_project_source_size(
    entry_src: &str,
    virtual_files: &BTreeMap<String, String>,
) -> Result<(), String> {
    let total_bytes = virtual_files
        .values()
        .fold(entry_src.len(), |acc, src| acc.saturating_add(src.len()));
    if total_bytes > MAX_WASM_SOURCE_BYTES {
        return Err(format!(
            "Project source inputs ({total_bytes} bytes) exceed maximum supported WebAssembly size ({MAX_WASM_SOURCE_BYTES} bytes)"
        ));
    }
    Ok(())
}

/// Deserializes a plain JavaScript object (`Record<string, string>`) into a [`BTreeMap`],
/// treating `null` and `undefined` as an empty virtual file map.
fn parse_virtual_files_js(virtual_files_js: JsValue) -> Result<BTreeMap<String, String>, JsError> {
    if virtual_files_js.is_null() || virtual_files_js.is_undefined() {
        return Ok(BTreeMap::new());
    }
    serde_wasm_bindgen::from_value::<BTreeMap<String, String>>(virtual_files_js)
        .map_err(|err| JsError::new(&format!("Invalid virtual files map: {err}")))
}

/// Builds a single-line oversized-input [`IdeDiagnostic`] without scanning the full buffer.
fn make_size_error_diagnostic(
    source: &str,
    file: Option<String>,
    size_error: String,
) -> IdeDiagnostic {
    let mut preview_end = source.len().min(64);
    while preview_end > 0 && !source.is_char_boundary(preview_end) {
        preview_end -= 1;
    }
    if let Some(newline_pos) = source[..preview_end].find(['\r', '\n']) {
        preview_end = newline_pos;
    }
    let end_col = source[..preview_end].encode_utf16().count() as u32;
    IdeDiagnostic {
        start_line: 0,
        start_col: 0,
        end_line: 0,
        end_col,
        severity: "error".to_string(),
        file,
        message: size_error,
        help: Some(
            "Split large specifications into smaller .frasm files or use the native frameassembly CLI."
                .to_string(),
        ),
    }
}

/// Enforces [`MAX_WASM_PCAP_BYTES`] on incoming `.pcap`/`.pcapng` capture buffers.
fn check_pcap_size(pcap_bytes: &[u8]) -> Result<(), ReversePcapError> {
    if pcap_bytes.len() > MAX_WASM_PCAP_BYTES {
        return Err(ReversePcapError::new(format!(
            "Capture input ({} bytes) exceeds maximum supported WebAssembly size ({MAX_WASM_PCAP_BYTES} bytes)",
            pcap_bytes.len()
        )));
    }
    Ok(())
}

/// Converts a UTF-8 byte offset within `source` into a zero-based `(line, utf16_col)` pair
/// suitable for Monaco Editor, CodeMirror 6, and VS Code diagnostics.
///
/// Clamps out-of-bounds offsets to `source.len()`, backs up mid-character offsets to the
/// preceding UTF-8 scalar boundary, treats `\r\n`, bare `\r`, and `\n` each as a single line
/// break without off-by-one column drift, and counts UTF-16 code units along the active line.
pub fn byte_offset_to_utf16_line_col(source: &str, byte_offset: usize) -> (u32, u32) {
    let mut safe_end = byte_offset.min(source.len());
    while safe_end > 0 && !source.is_char_boundary(safe_end) {
        safe_end -= 1;
    }

    let mut line: u32 = 0;
    let mut col_utf16: u32 = 0;
    let mut chars = source[..safe_end].chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                line += 1;
                col_utf16 = 0;
            }
            '\n' => {
                line += 1;
                col_utf16 = 0;
            }
            _ => col_utf16 += ch.len_utf16() as u32,
        }
    }
    (line, col_utf16)
}

/// Builds an [`IdeRange`] from UTF-8 byte offsets `[start_byte, end_byte)` in `source`.
fn make_ide_range(source: &str, start_byte: usize, end_byte: usize) -> IdeRange {
    let safe_start = start_byte.min(source.len());
    let safe_end = end_byte.max(safe_start).min(source.len());
    let (start_line, start_col) = byte_offset_to_utf16_line_col(source, safe_start);
    let (end_line, end_col) = byte_offset_to_utf16_line_col(source, safe_end);
    IdeRange {
        start_line,
        start_col,
        end_line,
        end_col,
    }
}

/// Advances a byte span at `start_byte` to a valid UTF-8 scalar boundary, extending zero-width
/// spans by one full UTF-8 scalar (`char::len_utf8`) and expanding partial multi-byte spans to
/// enclose the trailing character instead of collapsing to zero width.
fn non_empty_end_byte(source: &str, start_byte: usize, raw_len: usize) -> usize {
    let mut safe_start = start_byte.min(source.len());
    while safe_start > 0 && !source.is_char_boundary(safe_start) {
        safe_start -= 1;
    }
    if raw_len > 0 {
        let mut safe_end = safe_start.saturating_add(raw_len).min(source.len());
        while safe_end < source.len() && !source.is_char_boundary(safe_end) {
            safe_end += 1;
        }
        return safe_end;
    }
    let step = source
        .get(safe_start..)
        .and_then(|slice| slice.chars().next())
        .map_or(0, char::len_utf8);
    safe_start.saturating_add(step).min(source.len())
}

/// Builds an error-severity [`IdeDiagnostic`] from clamped UTF-8 byte offsets `[start_byte, end_byte)`.
#[cfg(test)]
fn make_diagnostic(
    source: &str,
    start_byte: usize,
    end_byte: usize,
    message: String,
    help: Option<String>,
) -> IdeDiagnostic {
    make_diagnostic_with_meta(source, start_byte, end_byte, "error", None, message, help)
}

/// Builds an [`IdeDiagnostic`] with explicit severity (`"error"` / `"warning"`) and optional file path.
fn make_diagnostic_with_meta(
    source: &str,
    start_byte: usize,
    end_byte: usize,
    severity: &str,
    file: Option<String>,
    message: String,
    help: Option<String>,
) -> IdeDiagnostic {
    let range = make_ide_range(source, start_byte, end_byte);
    IdeDiagnostic {
        start_line: range.start_line,
        start_col: range.start_col,
        end_line: range.end_line,
        end_col: range.end_col,
        severity: severity.to_string(),
        file,
        message,
        help,
    }
}

/// Extracts span coordinates, originating file metadata, and remediation hints from a
/// [`CompilerError`] and appends an `"error"`-severity [`IdeDiagnostic`].
fn push_compiler_error(
    default_source: &str,
    err: &CompilerError,
    diagnostics: &mut Vec<IdeDiagnostic>,
) {
    let message = err.to_string();
    let help = err.help().map(|help_text| help_text.to_string());
    let file = err.file().map(ToString::to_string);
    let source = err.src().unwrap_or(default_source);

    if let Some(mut labels) = err.labels()
        && let Some(span) = labels.next()
    {
        let start_byte = span.offset().min(source.len());
        let end_byte = non_empty_end_byte(source, start_byte, span.len());
        diagnostics.push(make_diagnostic_with_meta(
            source, start_byte, end_byte, "error", file, message, help,
        ));
    } else {
        let end_byte = non_empty_end_byte(source, 0, 0);
        diagnostics.push(make_diagnostic_with_meta(
            source, 0, end_byte, "error", file, message, help,
        ));
    }
}

/// Appends a non-blocking `"warning"`-severity [`IdeDiagnostic`] from a [`CompilerWarning`],
/// using `source` (the originating file's text) so UTF-16 spans stay exact across imports.
fn push_compiler_warning(
    source: &str,
    file: Option<String>,
    warning: &CompilerWarning,
    diagnostics: &mut Vec<IdeDiagnostic>,
) {
    let start_byte = warning.span.0.min(source.len());
    let end_byte = non_empty_end_byte(source, start_byte, warning.span.1);
    diagnostics.push(make_diagnostic_with_meta(
        source,
        start_byte,
        end_byte,
        "warning",
        file,
        warning.message.clone(),
        warning.help.clone(),
    ));
}

/// Validates `.frasm` source via `< 1 ms` lexer, parser, and semantic checks, returning typed
/// [`IdeDiagnostic`] entries (`"error"` and non-blocking `"warning"`) without synthesizing wire frames.
pub fn validate_frasm_to_diagnostics(source: &str) -> Vec<IdeDiagnostic> {
    if let Err(size_error) = check_source_size(source) {
        return vec![make_size_error_diagnostic(source, None, size_error)];
    }

    let mut diagnostics = Vec::new();
    match parse_program(source) {
        Ok(program) => {
            for warning in &program.warnings {
                push_compiler_warning(source, warning.file.clone(), warning, &mut diagnostics);
            }
        }
        Err(err) => push_compiler_error(source, &err, &mut diagnostics),
    }
    diagnostics
}

/// Validates a multi-file virtual `.frasm` project via [`load_virtual_project`] under
/// [`CompileLimits::WASM`], returning per-file `"error"` and `"warning"` diagnostics.
pub fn validate_frasm_project_to_diagnostics(
    entry_name: &str,
    entry_src: &str,
    virtual_files: &BTreeMap<String, String>,
    allow_library: bool,
) -> Vec<IdeDiagnostic> {
    if let Err(size_error) = check_project_source_size(entry_src, virtual_files) {
        return vec![make_size_error_diagnostic(
            entry_src,
            Some(entry_name.to_string()),
            size_error,
        )];
    }

    let mut diagnostics = Vec::new();
    match load_virtual_project(
        entry_name,
        entry_src,
        virtual_files,
        allow_library,
        CompileLimits::WASM,
    ) {
        Ok(project) => {
            let merge_res = project.with_program(|program| {
                for warning in &program.warnings {
                    let file = warning
                        .file
                        .clone()
                        .or_else(|| Some(project.entry_file.clone()));
                    let source = file
                        .as_deref()
                        .and_then(|target| {
                            project
                                .files()
                                .find(|(path, _)| *path == target)
                                .map(|(_, content)| content)
                        })
                        .unwrap_or(entry_src);
                    push_compiler_warning(source, file, warning, &mut diagnostics);
                }
            });
            if let Err(err) = merge_res {
                push_compiler_error(entry_src, &err, &mut diagnostics);
            }
        }
        Err(err) => push_compiler_error(entry_src, &err, &mut diagnostics),
    }
    diagnostics
}

/// Validates `.frasm` source and returns UTF-16 line/column diagnostics for Monaco, CodeMirror, and VS Code.
///
/// # Errors
/// Returns a JavaScript `Error` if diagnostic serialization fails.
#[wasm_bindgen(unchecked_return_type = "IdeDiagnostic[]")]
pub fn validate_frasm(source: &str) -> Result<JsValue, JsError> {
    let diagnostics = validate_frasm_to_diagnostics(source);
    Ok(serialize_to_js_object(&diagnostics)?)
}

/// Validates `.frasm` source and returns UTF-16 line/column diagnostics (`validateFrasm` camelCase alias).
///
/// # Errors
/// Returns a JavaScript `Error` if diagnostic serialization fails.
#[wasm_bindgen(js_name = validateFrasm, unchecked_return_type = "IdeDiagnostic[]")]
pub fn validate_frasm_js(source: &str) -> Result<JsValue, JsError> {
    validate_frasm(source)
}

/// Validates a multi-file virtual `.frasm` project (`entry_name`, `entry_src`, `virtual_files_js`,
/// `allow_library`) under [`CompileLimits::WASM`] and returns per-file UTF-16 diagnostics.
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is not a string map or serialization fails.
#[wasm_bindgen(unchecked_return_type = "IdeDiagnostic[]")]
pub fn validate_frasm_project(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    allow_library: bool,
) -> Result<JsValue, JsError> {
    let virtual_files = parse_virtual_files_js(virtual_files_js)?;
    let diagnostics =
        validate_frasm_project_to_diagnostics(entry_name, entry_src, &virtual_files, allow_library);
    Ok(serialize_to_js_object(&diagnostics)?)
}

/// Validates a multi-file virtual `.frasm` project (`validateFrasmProject` camelCase alias).
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is not a string map or serialization fails.
#[wasm_bindgen(js_name = validateFrasmProject, unchecked_return_type = "IdeDiagnostic[]")]
pub fn validate_frasm_project_js(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    allow_library: bool,
) -> Result<JsValue, JsError> {
    validate_frasm_project(entry_name, entry_src, virtual_files_js, allow_library)
}

/// Lightweight lexical token kind used by fault-tolerant IDE symbol extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolToken<'a> {
    /// Identifier or non-punctuation word (`host`, `flow`, `compile`, IP, MAC, user identifier).
    Word(&'a str),
    /// Left brace `{`.
    LBrace,
    /// Right brace `}`.
    RBrace,
    /// Left parenthesis `(`.
    LParen,
    /// Right parenthesis `)`.
    RParen,
    /// Comma `,`.
    Comma,
}

/// Tokenizes `source` into `(SymbolToken, start_byte, end_byte)` outside `//` comments and `"..."` strings
/// without failing on incomplete lines or unclosed quotes.
fn scan_symbol_tokens(source: &str) -> Vec<(SymbolToken<'_>, usize, usize)> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut cursor = if source.starts_with('\u{feff}') { 3 } else { 0 };

    while cursor < bytes.len() {
        let byte = bytes[cursor];
        if byte.is_ascii_whitespace() {
            cursor += 1;
        } else if byte == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
            cursor += 2;
            while cursor < bytes.len() && !matches!(bytes[cursor], b'\n' | b'\r') {
                cursor += 1;
            }
        } else if byte == b'"' {
            cursor += 1;
            while cursor < bytes.len() && !matches!(bytes[cursor], b'\n' | b'\r') {
                if bytes[cursor] == b'\\' {
                    cursor = (cursor + 2).min(bytes.len());
                } else if bytes[cursor] == b'"' {
                    cursor += 1;
                    break;
                } else {
                    cursor += 1;
                }
            }
        } else {
            match byte {
                b'{' => {
                    tokens.push((SymbolToken::LBrace, cursor, cursor + 1));
                    cursor += 1;
                }
                b'}' => {
                    tokens.push((SymbolToken::RBrace, cursor, cursor + 1));
                    cursor += 1;
                }
                b'(' => {
                    tokens.push((SymbolToken::LParen, cursor, cursor + 1));
                    cursor += 1;
                }
                b')' => {
                    tokens.push((SymbolToken::RParen, cursor, cursor + 1));
                    cursor += 1;
                }
                b',' => {
                    tokens.push((SymbolToken::Comma, cursor, cursor + 1));
                    cursor += 1;
                }
                _ => {
                    let start = cursor;
                    cursor += 1;
                    while cursor < bytes.len()
                        && !bytes[cursor].is_ascii_whitespace()
                        && !matches!(bytes[cursor], b'{' | b'}' | b'(' | b')' | b',' | b'"')
                        && !(bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/'))
                    {
                        cursor += 1;
                    }
                    if let Some(word) = source.get(start..cursor) {
                        tokens.push((SymbolToken::Word(word), start, cursor));
                    }
                }
            }
        }
    }

    tokens
}

/// Returns `true` if `word` is a valid `.frasm` identifier (`[A-Za-z_][A-Za-z0-9_]*(-[A-Za-z0-9_]+)*`).
fn is_valid_symbol_ident(word: &str) -> bool {
    let bytes = word.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let mut prev_hyphen = false;
    for &byte in &bytes[1..] {
        if byte == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if byte.is_ascii_alphanumeric() || byte == b'_' {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    !prev_hyphen
}

/// Returns `true` when `raw` matches a colon-, hyphen-, or Cisco dotted-quad MAC literal.
fn is_mac_literal(raw: &str) -> bool {
    let colon = raw.len() == 17
        && raw.as_bytes().iter().enumerate().all(|(i, b)| {
            if (i + 1).is_multiple_of(3) {
                *b == b':'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    let hyphen = raw.len() == 17
        && raw.as_bytes().iter().enumerate().all(|(i, b)| {
            if (i + 1).is_multiple_of(3) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    let cisco = raw.len() == 14
        && raw.as_bytes().iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 9 {
                *b == b'.'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    colon || hyphen || cisco
}

/// Computes the effective MAC display string for a host using 0-based main-file-first
/// `host_order_index` numbering (`frameassembly::linker` and `backend::derive_host_mac`),
/// reporting `"random (02:xx:xx:xx:xx:xx)"` for `mac random` and `"alias -> <other_host>"`
/// for host MAC aliases.
fn compute_derived_host_mac(
    explicit_mac: Option<&str>,
    ip_str: Option<&str>,
    host_order_index: usize,
) -> String {
    if let Some(mac) = explicit_mac {
        if mac.eq_ignore_ascii_case("random") {
            return "random (02:xx:xx:xx:xx:xx)".to_string();
        }
        if is_mac_literal(mac) {
            return mac.to_ascii_lowercase();
        }
        return format!("alias -> {mac}");
    }
    if let Some(raw_ip) = ip_str
        && let Ok(ip) = raw_ip.parse::<IpAddr>()
    {
        match ip {
            IpAddr::V4(v4) if v4.is_broadcast() => {
                return "ff:ff:ff:ff:ff:ff".to_string();
            }
            IpAddr::V4(v4) if (224..=239).contains(&v4.octets()[0]) => {
                let octets = v4.octets();
                return format!(
                    "01:00:5e:{:02x}:{:02x}:{:02x}",
                    octets[1] & 0x7f,
                    octets[2],
                    octets[3]
                );
            }
            IpAddr::V6(v6) if v6.octets()[0] == 0xff => {
                let octets = v6.octets();
                return format!(
                    "33:33:{:02x}:{:02x}:{:02x}:{:02x}",
                    octets[12], octets[13], octets[14], octets[15]
                );
            }
            _ => {}
        }
    }
    let id = (host_order_index as u32).saturating_add(1).to_be_bytes();
    format!(
        "00:00:{:02x}:{:02x}:{:02x}:{:02x}",
        id[0], id[1], id[2], id[3]
    )
}

/// Formats a host `ip`/`ipv4`/`ipv6` token (plus optional trailing CIDR pool) for [`IdeHostSymbol`],
/// reporting `"random (<cidr>)"`, `"random (10.0.0.0/24)"` (for `ip`/`ipv4`), or
/// `"random (fd00::/64)"` (for `ipv6`).
fn format_host_ip_symbol(field_kw: &str, value: &str, next_cidr: Option<&str>) -> (String, usize) {
    if value.eq_ignore_ascii_case("random") {
        if let Some(cidr) = next_cidr
            && cidr.contains('/')
        {
            return (format!("random ({cidr})"), 3);
        }
        let default_pool = if field_kw == "ipv6" {
            "fd00::/64"
        } else {
            "10.0.0.0/24"
        };
        return (format!("random ({default_pool})"), 2);
    }
    (value.to_string(), 2)
}

/// Advances `idx` from an opening `{` at `tokens[*idx]` past its matching `}`, returning the
/// inclusive ending byte offset (or `source_len` if the block is still unclosed mid-edit).
fn consume_balanced_braces(
    tokens: &[(SymbolToken<'_>, usize, usize)],
    idx: &mut usize,
    source_len: usize,
) -> usize {
    let mut depth = 0usize;
    let mut last_end = source_len;
    while let Some(&(token, _, end)) = tokens.get(*idx) {
        last_end = end;
        *idx += 1;
        match token {
            SymbolToken::LBrace => depth += 1,
            SymbolToken::RBrace => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return end;
                }
            }
            _ => {}
        }
    }
    last_end
}

/// Extracts fault-tolerant `host`, `flow`, and `capture` symbol definitions and UTF-16 ranges from
/// `source`, preserving outline, hover, and go-to-definition even while unrelated lines are mid-edit.
pub fn analyze_frasm_symbols_data(source: &str) -> IdeSymbolAnalysis {
    if source.len() > MAX_WASM_SOURCE_BYTES {
        return IdeSymbolAnalysis::default();
    }

    let tokens = scan_symbol_tokens(source);
    let mut analysis = IdeSymbolAnalysis::default();
    let mut cursor = 0usize;

    while let Some(&(token, kw_start, kw_end)) = tokens.get(cursor) {
        match token {
            SymbolToken::Word("host") => {
                cursor += 1;
                if let Some(&(SymbolToken::Word(name), name_start, name_end)) = tokens.get(cursor)
                    && is_valid_symbol_ident(name)
                {
                    cursor += 1;
                    let mut ip: Option<String> = None;
                    let mut mac: Option<String> = None;
                    let mut block_end = name_end;

                    if matches!(tokens.get(cursor), Some((SymbolToken::LBrace, _, _))) {
                        let body_start = cursor + 1;
                        block_end = consume_balanced_braces(&tokens, &mut cursor, source.len());
                        let body_end = cursor.saturating_sub(1);
                        let mut field_cursor = body_start;
                        while field_cursor < body_end {
                            match tokens.get(field_cursor) {
                                Some(&(
                                    SymbolToken::Word(field_kw @ ("ip" | "ipv4" | "ipv6")),
                                    _,
                                    _,
                                )) => {
                                    if let Some(&(SymbolToken::Word(val), _, _)) =
                                        tokens.get(field_cursor + 1)
                                    {
                                        let next_cidr = match tokens.get(field_cursor + 2) {
                                            Some(&(SymbolToken::Word(c), _, _))
                                                if field_cursor + 2 < body_end =>
                                            {
                                                Some(c)
                                            }
                                            _ => None,
                                        };
                                        let (formatted, step) =
                                            format_host_ip_symbol(field_kw, val, next_cidr);
                                        ip = Some(formatted);
                                        field_cursor += step;
                                        continue;
                                    }
                                }
                                Some(&(SymbolToken::Word("mac"), _, _)) => {
                                    if let Some(&(SymbolToken::Word(val), _, _)) =
                                        tokens.get(field_cursor + 1)
                                    {
                                        mac = Some(val.to_string());
                                        field_cursor += 2;
                                        continue;
                                    }
                                }
                                _ => {}
                            }
                            field_cursor += 1;
                        }
                    }

                    let host_order_index = analysis.hosts.len();
                    let derived_mac =
                        compute_derived_host_mac(mac.as_deref(), ip.as_deref(), host_order_index);
                    analysis.hosts.push(IdeHostSymbol {
                        name: name.to_string(),
                        ip,
                        mac,
                        derived_mac,
                        range: make_ide_range(source, kw_start, block_end.max(name_end)),
                        selection_range: make_ide_range(source, name_start, name_end),
                    });
                }
            }
            SymbolToken::Word("flow") => {
                cursor += 1;
                if let Some(&(SymbolToken::Word(name), name_start, name_end)) = tokens.get(cursor)
                    && is_valid_symbol_ident(name)
                {
                    cursor += 1;
                    let mut params = Vec::new();
                    let mut pending_param: Option<(&str, usize, usize)> = None;
                    let mut block_end = name_end;

                    if let Some(&(_, _, lparen_end)) = tokens
                        .get(cursor)
                        .filter(|tok| matches!(tok.0, SymbolToken::LParen))
                    {
                        block_end = lparen_end;
                        cursor += 1;
                        while let Some(&(param_token, param_start, param_end)) = tokens.get(cursor)
                        {
                            block_end = param_end;
                            match param_token {
                                SymbolToken::RParen => {
                                    if let Some((pname, ps, pe)) = pending_param.take() {
                                        params.push(IdeParamSymbol {
                                            name: pname.to_string(),
                                            selection_range: make_ide_range(source, ps, pe),
                                        });
                                    }
                                    cursor += 1;
                                    break;
                                }
                                SymbolToken::Comma => {
                                    if let Some((pname, ps, pe)) = pending_param.take() {
                                        params.push(IdeParamSymbol {
                                            name: pname.to_string(),
                                            selection_range: make_ide_range(source, ps, pe),
                                        });
                                    }
                                    cursor += 1;
                                }
                                SymbolToken::Word(param_name)
                                    if is_valid_symbol_ident(param_name) =>
                                {
                                    // Keep the last identifier in each comma-separated slot so optional
                                    // v4.0.0 type prefixes (e.g. `port sport`) resolve to `sport`.
                                    pending_param = Some((param_name, param_start, param_end));
                                    cursor += 1;
                                }
                                SymbolToken::LBrace => {
                                    if let Some((pname, ps, pe)) = pending_param.take() {
                                        params.push(IdeParamSymbol {
                                            name: pname.to_string(),
                                            selection_range: make_ide_range(source, ps, pe),
                                        });
                                    }
                                    break;
                                }
                                _ => {
                                    cursor += 1;
                                }
                            }
                        }
                    }

                    if matches!(tokens.get(cursor), Some((SymbolToken::LBrace, _, _))) {
                        block_end = consume_balanced_braces(&tokens, &mut cursor, source.len());
                    }

                    analysis.flows.push(IdeFlowSymbol {
                        name: name.to_string(),
                        params,
                        range: make_ide_range(source, kw_start, block_end.max(name_end)),
                        selection_range: make_ide_range(source, name_start, name_end),
                    });
                }
            }
            SymbolToken::Word("capture") => {
                cursor += 1;
                let mut block_end = kw_end;
                if matches!(tokens.get(cursor), Some((SymbolToken::LBrace, _, _))) {
                    block_end = consume_balanced_braces(&tokens, &mut cursor, source.len());
                }
                analysis.capture = Some(IdeBlockSymbol {
                    range: make_ide_range(source, kw_start, block_end.max(kw_end)),
                    selection_range: make_ide_range(source, kw_start, kw_end),
                });
            }
            SymbolToken::LBrace => {
                let _ = consume_balanced_braces(&tokens, &mut cursor, source.len());
            }
            _ => {
                cursor += 1;
            }
        }
    }

    analysis
}

/// Analyzes `.frasm` source and returns fault-tolerant `host`, `flow`, and `capture` UTF-16 symbols
/// for VS Code Outline, Hover, Go-to-Definition, and Completion providers.
///
/// # Errors
/// Returns a JavaScript `Error` if symbol serialization fails.
#[wasm_bindgen(js_name = analyzeFrasmSymbols, unchecked_return_type = "IdeSymbolAnalysis")]
pub fn analyze_frasm_symbols_js(source: &str) -> Result<JsValue, JsError> {
    let symbols = analyze_frasm_symbols_data(source);
    Ok(serialize_to_js_object(&symbols)?)
}

/// Builds the complete [`IdeLanguageData`] descriptor directly from [`frameassembly::ast::registry`].
pub fn get_frasm_language_data_model() -> IdeLanguageData {
    let candidate_transports = [
        (TransportProto::Tcp, "tcp"),
        (TransportProto::Udp, "udp"),
        (TransportProto::Sctp, "sctp"),
        (TransportProto::Dccp, "dccp"),
        (TransportProto::Udplite, "udplite"),
    ];

    let protocols = ALL_PROTOCOLS
        .iter()
        .map(|meta| {
            let default_transport = match meta.transport {
                TransportClass::L2MacOnly | TransportClass::L2OptionalUdp => "Ethernet",
                TransportClass::L3Raw => "IP",
                TransportClass::L7Sctp => "SCTP",
                TransportClass::L4Native => meta.protocol.display_label(),
                TransportClass::L3Udp
                | TransportClass::L3UdpOptional
                | TransportClass::L3Tcp
                | TransportClass::L3DualTcpUdp
                | TransportClass::L7Tcp
                | TransportClass::L7Udp
                | TransportClass::L7DualTcpUdp => {
                    if meta.default_tcp {
                        "TCP"
                    } else {
                        "UDP"
                    }
                }
            };
            let transports = candidate_transports
                .into_iter()
                .filter_map(|(transport, label)| {
                    meta.supports_transport(transport).then_some(label)
                })
                .collect();

            IdeProtocolInfo {
                keyword: meta.keyword,
                display_label: meta.protocol.display_label(),
                layer: meta.layer.as_str(),
                default_transport,
                default_port: meta.default_port,
                requires_ip: meta.requires_ip(),
                transports,
                modifiers: meta.modifiers,
            }
        })
        .collect();

    let prelude_flows = PRELUDE_FLOW_METADATA
        .iter()
        .map(|meta| IdePreludeFlowInfo {
            name: meta.name,
            module: meta.module,
            signature: meta.signature,
            summary: meta.summary,
        })
        .collect();

    IdeLanguageData {
        protocols,
        prelude_flows,
        universal_modifiers: UNIVERSAL_MODIFIERS,
        structural_keywords: STRUCTURAL_KEYWORDS,
        time_units: TIME_UNITS,
        snmp_value_keywords: SNMP_VALUE_KEYWORDS,
    }
}

/// Returns static protocol, modifier, transport, and keyword metadata from the compiler registry.
///
/// # Errors
/// Returns a JavaScript `Error` if serialization fails.
#[wasm_bindgen(js_name = getFrasmLanguageData, unchecked_return_type = "IdeLanguageData")]
pub fn get_frasm_language_data_js() -> Result<JsValue, JsError> {
    let data = get_frasm_language_data_model();
    Ok(serialize_to_js_object(&data)?)
}

/// Streaming [`FrameSink`] that counts every emitted frame while lazily formatting hex dumps
/// and packet summaries strictly inside `[offset, offset + limit)`.
struct PagedPreviewSink {
    /// Zero-based starting frame index to include.
    offset: usize,
    /// Maximum number of preview entries to collect.
    limit: usize,
    /// Total number of frames observed across the compilation stream.
    total_packets: usize,
    /// Timestamp of frame #1 in nanoseconds for relative `timestamp_ms` offsets.
    base_ns: Option<u64>,
    /// Lazily formatted preview rows for the requested window.
    previews: Vec<PacketPreview>,
}

impl FrameSink for PagedPreviewSink {
    fn emit_frame(&mut self, frame: CompiledFrame) -> Result<(), String> {
        let idx = self.total_packets;
        self.total_packets = self.total_packets.saturating_add(1);
        let base_ns = *self.base_ns.get_or_insert(frame.timestamp_ns);
        let end = self.offset.saturating_add(self.limit);
        if idx >= self.offset && idx < end {
            let hex = format_hex_spaced(&frame.data);
            let (source_dest, detected_proto, summary) =
                summarize_frame_with_linktype(&frame.data, frame.linktype);
            let label = frame.protocol.display_label();
            let protocol = if label.is_empty() {
                detected_proto
            } else {
                label.to_string()
            };
            self.previews.push(PacketPreview {
                index: idx + 1,
                timestamp_ms: frame.timestamp_ns.saturating_sub(base_ns) as f64 / 1_000_000.0,
                length: frame.data.len(),
                hex,
                source_dest,
                protocol,
                summary,
            });
        }
        Ok(())
    }
}

/// Serializes compiled frames into a classic single-linktype libpcap (`.pcap`) byte vector.
fn serialize_compiled_classic_pcap(compiled: Vec<CompiledFrame>) -> Result<Vec<u8>, String> {
    let packets: Vec<(Vec<u8>, u64, u32)> = compiled
        .into_iter()
        .map(|frame| (frame.data, frame.timestamp_ns, frame.linktype))
        .collect();
    serialize_classic_pcap_with_linktypes(&packets)
}

/// Serializes compiled frames and host metadata into a nanosecond multi-IDB `PCAPNG` byte vector.
fn serialize_compiled_pcapng(
    compiled: Vec<CompiledFrame>,
    hosts: &[(String, IpAddr)],
) -> Result<Vec<u8>, String> {
    let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = compiled
        .into_iter()
        .map(|frame| {
            (
                frame.data,
                frame.timestamp_ns,
                frame.comment,
                frame.linktype,
            )
        })
        .collect();
    serialize_pcapng_with_linktypes(&raw_meta, hosts)
}

/// Compiles `.frasm` source with lazy hex formatting strictly for frames in `[offset, offset + limit)`,
/// returning the total frame count alongside the requested [`PacketPreview`] page.
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, semantic validation, [`CompileLimits::WASM`], or wire synthesis fails.
pub fn inspect_frasm_paged_data(
    source: &str,
    offset: usize,
    limit: usize,
    seed: Option<u64>,
) -> Result<PagedPacketPreviews, String> {
    check_source_size(source)?;
    let program = parse_program(source).map_err(|e| e.to_string())?;
    let mut sink = PagedPreviewSink {
        offset,
        limit,
        total_packets: 0,
        base_ns: None,
        previews: Vec::new(),
    };
    let _ = stream_program_with_sink(
        &program,
        CompileOptions {
            seed_override: seed,
            limits: CompileLimits::WASM,
        },
        &mut sink,
    )?;
    Ok(PagedPacketPreviews {
        total_packets: sink.total_packets,
        previews: sink.previews,
    })
}

/// Compiles `.frasm` source into typed [`PacketPreview`] entries without invoking JS bindings,
/// delegating frame dissection to [`frameassembly::inspect::summarize_frame`].
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, semantic validation, or wire synthesis fails.
pub fn inspect_frasm_to_previews(source: &str) -> Result<Vec<PacketPreview>, String> {
    inspect_frasm_paged_data(source, 0, usize::MAX, None).map(|page| page.previews)
}

/// Returns decoded frame metadata, endpoint/protocol summaries, and hex strings for `.frasm` source.
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`], compilation fails,
/// or JS serialization fails.
#[wasm_bindgen(unchecked_return_type = "PacketPreview[]")]
pub fn inspect_frasm(source: &str) -> Result<JsValue, JsError> {
    let previews = inspect_frasm_to_previews(source).map_err(|e| JsError::new(&e))?;
    Ok(serialize_to_js_object(&previews)?)
}

/// Returns decoded frame metadata for `.frasm` source (`inspectFrasm` camelCase alias).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`], compilation fails,
/// or JS serialization fails.
#[wasm_bindgen(js_name = inspectFrasm, unchecked_return_type = "PacketPreview[]")]
pub fn inspect_frasm_js(source: &str) -> Result<JsValue, JsError> {
    inspect_frasm(source)
}

/// Returns a lazy-hex paginated preview window `{ totalPackets, previews }` for `.frasm` source
/// using an optional PRNG `seed` (`Option<u64>`, JS `bigint | undefined`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`], compilation fails,
/// or JS serialization fails.
#[wasm_bindgen(unchecked_return_type = "PagedPacketPreviews")]
pub fn inspect_frasm_paged(
    source: &str,
    offset: usize,
    limit: usize,
    seed: Option<u64>,
) -> Result<JsValue, JsError> {
    let page =
        inspect_frasm_paged_data(source, offset, limit, seed).map_err(|e| JsError::new(&e))?;
    Ok(serialize_to_js_object(&page)?)
}

/// Returns a lazy-hex paginated preview window (`inspectFrasmPaged` camelCase alias).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`], compilation fails,
/// or JS serialization fails.
#[wasm_bindgen(js_name = inspectFrasmPaged, unchecked_return_type = "PagedPacketPreviews")]
pub fn inspect_frasm_paged_js(
    source: &str,
    offset: usize,
    limit: usize,
    seed: Option<u64>,
) -> Result<JsValue, JsError> {
    inspect_frasm_paged(source, offset, limit, seed)
}

/// Compiles `.frasm` source with an optional fallback PRNG `seed` into a classic libpcap (`.pcap`)
/// byte vector under [`CompileLimits::WASM`].
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, wire synthesis, or serialization fails.
pub fn compile_frasm_to_pcap_with_seed_bytes(
    source: &str,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    check_source_size(source)?;
    let program = parse_program(source).map_err(|e| e.to_string())?;
    let (compiled, _) = compile_program_with_options(
        &program,
        CompileOptions {
            seed_override: seed,
            limits: CompileLimits::WASM,
        },
    )?;
    serialize_compiled_classic_pcap(compiled)
}

/// Compiles `.frasm` source into an in-memory classic libpcap (`.pcap`) byte vector without invoking JS bindings.
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, wire synthesis, or serialization fails.
pub fn compile_frasm_to_pcap(source: &str) -> Result<Vec<u8>, String> {
    compile_frasm_to_pcap_with_seed_bytes(source, None)
}

/// Compiles `.frasm` source into a classic libpcap (`.pcap`) byte array (`compileFrasmToPcap` JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `JsValue` error if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, validation, or serialization fails.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = compileFrasmToPcap)]
pub fn compile_frasm_to_pcap_js(source: &str) -> Result<Vec<u8>, JsValue> {
    compile_frasm_to_pcap(source).map_err(|e| JsError::new(&e).into())
}

/// Compiles `.frasm` source into a classic libpcap (`.pcap`) byte array (`compile_frasm_to_pcap` JS alias).
///
/// # Errors
/// Returns a JavaScript `JsValue` error if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, validation, or serialization fails.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = compile_frasm_to_pcap)]
pub fn compile_frasm_to_pcap_wasm(source: &str) -> Result<Vec<u8>, JsValue> {
    compile_frasm_to_pcap(source).map_err(|e| JsError::new(&e).into())
}

/// Compiles `.frasm` source with an optional PRNG `seed` into a classic `.pcap` byte array (JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen]
pub fn compile_frasm_to_pcap_with_seed(
    source: &str,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    compile_frasm_to_pcap_with_seed_bytes(source, seed).map_err(|e| JsError::new(&e))
}

/// Compiles `.frasm` source with an optional PRNG `seed` into a classic `.pcap` byte array (`compileFrasmToPcapWithSeed`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen(js_name = compileFrasmToPcapWithSeed)]
pub fn compile_frasm_to_pcap_with_seed_js(
    source: &str,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    compile_frasm_to_pcap_with_seed(source, seed)
}

/// Compiles `.frasm` source with an optional fallback PRNG `seed` into an in-memory PCAPNG byte
/// vector under [`CompileLimits::WASM`].
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, wire synthesis, or PCAPNG serialization fails.
pub fn compile_frasm_to_pcapng_bytes_with_seed(
    source: &str,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    check_source_size(source)?;
    let program = parse_program(source).map_err(|e| e.to_string())?;
    let (compiled, hosts) = compile_program_with_options(
        &program,
        CompileOptions {
            seed_override: seed,
            limits: CompileLimits::WASM,
        },
    )?;
    serialize_compiled_pcapng(compiled, &hosts)
}

/// Compiles `.frasm` source into an in-memory PCAPNG byte vector with `NameResolutionBlock` host
/// metadata and per-frame `comment` options without invoking JS bindings.
///
/// # Errors
/// Returns a human-readable error string if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or if
/// parsing, wire synthesis, or PCAPNG serialization fails.
pub fn compile_frasm_to_pcapng_bytes(source: &str) -> Result<Vec<u8>, String> {
    compile_frasm_to_pcapng_bytes_with_seed(source, None)
}

/// Compiles `.frasm` source into a standards-compliant PCAPNG byte array (JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen]
pub fn compile_frasm_to_pcapng(source: &str) -> Result<Vec<u8>, JsError> {
    compile_frasm_to_pcapng_bytes(source).map_err(|e| JsError::new(&e))
}

/// Compiles `.frasm` source into a standards-compliant PCAPNG byte array (`compileFrasm` alias).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen(js_name = compileFrasm)]
pub fn compile_frasm(source: &str) -> Result<Vec<u8>, JsError> {
    compile_frasm_to_pcapng(source)
}

/// Compiles `.frasm` source with an optional PRNG `seed` into a `PCAPNG` byte array (JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen]
pub fn compile_frasm_with_seed(source: &str, seed: Option<u64>) -> Result<Vec<u8>, JsError> {
    compile_frasm_to_pcapng_bytes_with_seed(source, seed).map_err(|e| JsError::new(&e))
}

/// Compiles `.frasm` source with an optional PRNG `seed` into a `PCAPNG` byte array (`compileFrasmWithSeed`).
///
/// # Errors
/// Returns a JavaScript `Error` if `source` exceeds [`MAX_WASM_SOURCE_BYTES`] or compilation fails.
#[wasm_bindgen(js_name = compileFrasmWithSeed)]
pub fn compile_frasm_with_seed_js(source: &str, seed: Option<u64>) -> Result<Vec<u8>, JsError> {
    compile_frasm_with_seed(source, seed)
}

/// Compiles a multi-file virtual `.frasm` project into an in-memory `PCAPNG` byte vector under
/// [`CompileLimits::WASM`].
///
/// # Errors
/// Returns a human-readable error string if aggregate input size exceeds [`MAX_WASM_SOURCE_BYTES`]
/// or if loading, parsing, validation, wire synthesis, or serialization fails.
pub fn compile_frasm_project_to_pcapng_bytes(
    entry_name: &str,
    entry_src: &str,
    virtual_files: &BTreeMap<String, String>,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    check_project_source_size(entry_src, virtual_files)?;
    let project = load_virtual_project(
        entry_name,
        entry_src,
        virtual_files,
        false,
        CompileLimits::WASM,
    )
    .map_err(|e| e.to_string())?;
    let (compiled, hosts) = project
        .with_program(|program| {
            compile_program_with_options(
                program,
                CompileOptions {
                    seed_override: seed,
                    limits: CompileLimits::WASM,
                },
            )
        })
        .map_err(|e| e.to_string())??;
    serialize_compiled_pcapng(compiled, &hosts)
}

/// Compiles a multi-file virtual `.frasm` project into an in-memory classic `.pcap` byte vector
/// under [`CompileLimits::WASM`].
///
/// # Errors
/// Returns a human-readable error string if aggregate input size exceeds [`MAX_WASM_SOURCE_BYTES`]
/// or if loading, parsing, validation, wire synthesis, or serialization fails.
pub fn compile_frasm_project_to_pcap_bytes(
    entry_name: &str,
    entry_src: &str,
    virtual_files: &BTreeMap<String, String>,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    check_project_source_size(entry_src, virtual_files)?;
    let project = load_virtual_project(
        entry_name,
        entry_src,
        virtual_files,
        false,
        CompileLimits::WASM,
    )
    .map_err(|e| e.to_string())?;
    let (compiled, _) = project
        .with_program(|program| {
            compile_program_with_options(
                program,
                CompileOptions {
                    seed_override: seed,
                    limits: CompileLimits::WASM,
                },
            )
        })
        .map_err(|e| e.to_string())??;
    serialize_compiled_classic_pcap(compiled)
}

/// Compiles a multi-file virtual `.frasm` project into a `PCAPNG` byte array (JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is invalid, source limits are exceeded, or
/// compilation fails.
#[wasm_bindgen]
pub fn compile_frasm_project_to_pcapng(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    let virtual_files = parse_virtual_files_js(virtual_files_js)?;
    compile_frasm_project_to_pcapng_bytes(entry_name, entry_src, &virtual_files, seed)
        .map_err(|e| JsError::new(&e))
}

/// Compiles a multi-file virtual `.frasm` project into a `PCAPNG` byte array (`compileFrasmProjectToPcapng`).
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is invalid, source limits are exceeded, or
/// compilation fails.
#[wasm_bindgen(js_name = compileFrasmProjectToPcapng)]
pub fn compile_frasm_project_to_pcapng_js(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    compile_frasm_project_to_pcapng(entry_name, entry_src, virtual_files_js, seed)
}

/// Compiles a multi-file virtual `.frasm` project into a classic `.pcap` byte array (JS `Uint8Array`).
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is invalid, source limits are exceeded, or
/// compilation fails.
#[wasm_bindgen]
pub fn compile_frasm_project_to_pcap(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    let virtual_files = parse_virtual_files_js(virtual_files_js)?;
    compile_frasm_project_to_pcap_bytes(entry_name, entry_src, &virtual_files, seed)
        .map_err(|e| JsError::new(&e))
}

/// Compiles a multi-file virtual `.frasm` project into a classic `.pcap` byte array (`compileFrasmProjectToPcap`).
///
/// # Errors
/// Returns a JavaScript `Error` if `virtual_files_js` is invalid, source limits are exceeded, or
/// compilation fails.
#[wasm_bindgen(js_name = compileFrasmProjectToPcap)]
pub fn compile_frasm_project_to_pcap_js(
    entry_name: &str,
    entry_src: &str,
    virtual_files_js: JsValue,
    seed: Option<u64>,
) -> Result<Vec<u8>, JsError> {
    compile_frasm_project_to_pcap(entry_name, entry_src, virtual_files_js, seed)
}

/// Shared size-guarded core decompilation helper returning [`ReverseOutput`] or [`ReversePcapError`].
fn reverse_pcap_core(pcap_bytes: &[u8]) -> Result<ReverseOutput, ReversePcapError> {
    check_pcap_size(pcap_bytes)?;
    reverse_pcap_bytes(pcap_bytes).map_err(|err| ReversePcapError::new(err.to_string()))
}

/// Decompiles an in-memory `.pcap` or `.pcapng` byte slice into a typed [`ReversePcapResult`]
/// or [`ReversePcapError`] without invoking JavaScript heap bindings.
///
/// # Errors
/// Returns [`ReversePcapError`] if `pcap_bytes` exceeds [`MAX_WASM_PCAP_BYTES`] or is not a
/// valid `.pcap` or `.pcapng` capture.
pub fn reverse_pcap_to_result(pcap_bytes: &[u8]) -> Result<ReversePcapResult, ReversePcapError> {
    reverse_pcap_core(pcap_bytes).map(ReversePcapResult::from)
}

/// Decompiles an in-memory `.pcap` or `.pcapng` capture (`Uint8Array`) into canonical `.frasm`
/// source code, summary counts, and warnings (`{ success: true, frasm, packetCount, hostCount, warnings }`).
///
/// # Errors
/// Returns a structured plain `JsValue` error object (`{ success: false, error, message }`) if
/// `pcap_bytes` exceeds [`MAX_WASM_PCAP_BYTES`] or is not a valid `.pcap` or `.pcapng` capture.
#[wasm_bindgen(unchecked_return_type = "ReversePcapResult")]
pub fn reverse_pcap(pcap_bytes: &[u8]) -> Result<JsValue, JsValue> {
    match reverse_pcap_core(pcap_bytes) {
        Ok(reverse_output) => {
            let payload = ReversePcapJsPayload {
                success: true,
                frasm: &reverse_output.frasm,
                packet_count: reverse_output.packet_count,
                host_count: reverse_output.host_count,
                warnings: &reverse_output.warnings,
            };
            serialize_to_js_object(&payload).map_err(|err| JsValue::from_str(&err.to_string()))
        }
        Err(err) => {
            let fallback = err.message.clone();
            Err(serialize_to_js_object(&err).unwrap_or_else(|_| JsValue::from_str(&fallback)))
        }
    }
}

/// Decompiles an in-memory `.pcap` or `.pcapng` capture (`reversePcap` camelCase alias).
///
/// # Errors
/// Returns a structured plain `JsValue` error object (`{ success: false, error, message }`) if
/// `pcap_bytes` exceeds [`MAX_WASM_PCAP_BYTES`] or is not a valid `.pcap` or `.pcapng` capture.
#[wasm_bindgen(js_name = reversePcap, unchecked_return_type = "ReversePcapResult")]
pub fn reverse_pcap_js(pcap_bytes: &[u8]) -> Result<JsValue, JsValue> {
    reverse_pcap(pcap_bytes)
}

/// Serializes `(frame_bytes, timestamp_ns)` tuples into an in-memory PCAPNG byte vector
/// with nanosecond timestamp resolution (`IfTsResol = 9`).
pub fn packets_to_pcapng(packets: &[(Vec<u8>, u64)]) -> Vec<u8> {
    serialize_pcapng(packets).unwrap_or_default()
}

/// Unit tests for UTF-16 span mapping, diagnostics, symbol extraction, registry metadata,
/// packet previews, PCAP/PCAPNG serialization, input size caps, and capture decompilation.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use frameassembly::backend::compile_program;

    /// Verifies that `byte_offset_to_utf16_line_col` maps multi-byte UTF-8 and astral-plane
    /// surrogate pairs to zero-based UTF-16 line and column indices and clamps mid-character offsets.
    #[test]
    fn test_utf16_line_col_handles_multibyte_utf8_and_surrogate_pairs() {
        let src = "host host1 { ip 10.0.0.1 }\n// 🔥\ncapture { host1 -> host1 icmp }";
        assert_eq!(byte_offset_to_utf16_line_col(src, 0), (0, 0));
        let line2_start = src.find("//").unwrap_or(0);
        assert_eq!(byte_offset_to_utf16_line_col(src, line2_start + 7), (1, 5));
        assert_eq!(byte_offset_to_utf16_line_col(src, line2_start + 5), (1, 3));
        assert_eq!(
            byte_offset_to_utf16_line_col(src, src.len() + 100),
            byte_offset_to_utf16_line_col(src, src.len())
        );

        let emoji_src = "🔥";
        assert_eq!(non_empty_end_byte(emoji_src, 0, 0), 4);
        let range = make_ide_range(emoji_src, 0, non_empty_end_byte(emoji_src, 0, 0));
        assert_eq!((range.start_col, range.end_col), (0, 2));
    }

    /// Verifies that `byte_offset_to_utf16_line_col`, `make_diagnostic`, and
    /// `validate_frasm_to_diagnostics` handle `\r\n` (CRLF), bare `\r`, astral emoji before `\r\n`,
    /// and zero-width EOF clamping without off-by-one UTF-16 column drift.
    #[test]
    fn test_utf16_line_col_handles_crlf_bare_cr_and_eof_clamp() {
        let crlf = "host a { ip 10.0.0.1 }\r\n// 🔥\r\ncapture { a -> a icmp }";
        let comment_pos = crlf.find("//").unwrap_or(0);
        assert_eq!(
            byte_offset_to_utf16_line_col(crlf, comment_pos - 2),
            (0, 22)
        );
        assert_eq!(byte_offset_to_utf16_line_col(crlf, comment_pos), (1, 0));
        assert_eq!(byte_offset_to_utf16_line_col(crlf, comment_pos + 7), (1, 5));
        assert_eq!(byte_offset_to_utf16_line_col(crlf, comment_pos + 8), (2, 0));
        assert_eq!(byte_offset_to_utf16_line_col(crlf, comment_pos + 9), (2, 0));
        assert_eq!(
            byte_offset_to_utf16_line_col(crlf, comment_pos + 16),
            (2, 7)
        );

        let bare_cr = "host a { ip 10.0.0.1 }\r// 🔥\rcapture { a -> a icmp }";
        let bare_comment_pos = bare_cr.find("//").unwrap_or(0);
        assert_eq!(
            byte_offset_to_utf16_line_col(bare_cr, bare_comment_pos),
            (1, 0)
        );
        assert_eq!(
            byte_offset_to_utf16_line_col(bare_cr, bare_comment_pos + 7),
            (1, 5)
        );
        assert_eq!(
            byte_offset_to_utf16_line_col(bare_cr, bare_comment_pos + 8),
            (2, 0)
        );

        let crlf_err = "host a { ip 10.0.0.1 }\r\ncapture {\r\n    a -> a icmp ECHO_REQUEST\r\n}";
        let diagnostics = validate_frasm_to_diagnostics(crlf_err);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].start_line, 2);
        assert_eq!(diagnostics[0].start_col, 16);
        assert_eq!(diagnostics[0].end_line, 2);
        assert_eq!(diagnostics[0].end_col, 28);

        let eof_diag = make_diagnostic(
            "host a {\r\n",
            usize::MAX,
            usize::MAX,
            "eof".to_string(),
            None,
        );
        assert_eq!((eof_diag.start_line, eof_diag.start_col), (1, 0));
        assert_eq!((eof_diag.end_line, eof_diag.end_col), (1, 0));
    }

    /// Verifies in-memory `.frasm` -> PCAPNG compilation, LUT hex formatting, enriched `PacketPreview`
    /// summaries, and `reverse_pcap_to_result` warnings propagation.
    #[test]
    fn test_packets_to_pcapng_preview_and_reverse_pcap_roundtrip_in_memory() {
        assert_eq!(format_hex_spaced(&[0x00, 0xab, 0xff]), "00 ab ff");
        assert_eq!(format_hex_spaced(&[]), "");

        let src = "host host1 { ip 192.0.2.10 mac 00:11:22:33:44:55 }\n\
                   host host2 { ip 192.0.2.20 mac 00:aa:bb:cc:dd:ee }\n\
                   capture {\n\
                       host1 -> host2 vlan 100 dns query txid 0x1a2b qname \"example.com\" qtype \"a\"\n\
                   }";
        assert!(validate_frasm_to_diagnostics(src).is_empty());

        let previews = inspect_frasm_to_previews(src).expect("inspect valid .frasm");
        assert_eq!(previews.len(), 1);
        assert_eq!(previews[0].index, 1);
        assert_eq!(previews[0].source_dest, "192.0.2.10 -> 192.0.2.20");
        assert_eq!(previews[0].protocol, "DNS");
        assert!(previews[0].summary.contains("[VLAN=100]"));
        assert!(!previews[0].hex.is_empty());

        let program = parse_program(src).expect("parse valid .frasm");
        let packets = compile_program(&program).expect("compile packets");
        let pcapng_bytes = packets_to_pcapng(&packets);

        let reversed = reverse_pcap_to_result(&pcapng_bytes).expect("reverse pcapng bytes");
        assert!(reversed.success);
        assert_eq!(reversed.packet_count, 1);
        assert_eq!(reversed.host_count, 2);
        assert!(reversed.warnings.is_empty());
        assert!(reversed.frasm.contains("host1"));
        assert!(reversed.frasm.contains("host2"));
        assert!(reversed.frasm.contains("dns"));
    }

    /// Verifies semantic spans, keyword typo hints in `IdeDiagnostic.help`, fault-tolerant symbol
    /// extraction, and registry language data.
    #[test]
    fn test_validate_frasm_semantics_symbols_and_registry_data() {
        let bad_sem = "host host1 { ip 10.0.0.1 }\n\
                       host host2 { ip 2001:db8::2 }\n\
                       capture {\n\
                           host1 -> host2 icmp echorequest\n\
                       }";
        let diagnostics = validate_frasm_to_diagnostics(bad_sem);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].start_line, 3);

        let bad_kw = "host host1 { ip 10.0.0.1 }\n\
                      capture {\n\
                          host1 -> host1 icmp echo_request\n\
                      }";
        let kw_diags = validate_frasm_to_diagnostics(bad_kw);
        assert_eq!(kw_diags.len(), 1);
        let help = kw_diags[0].help.as_deref().unwrap_or("");
        assert!(
            help.contains("replace 'echo_request' with 'echorequest'"),
            "expected keyword typo help hint, got: {help}"
        );

        let mid_edit = "// header\n\
                        host client { ip 10.0.0.10 }\n\
                        host server { ip 10.0.0.20 mac aa:bb:cc:dd:ee:ff }\n\
                        flow web(c, s) {\n\
                            c -> s tls clienthello sni \"unclosed\n\
                        }\n\
                        capture { web(client, server) }";
        let symbols = analyze_frasm_symbols_data(mid_edit);
        assert_eq!(symbols.hosts.len(), 2);
        assert_eq!(symbols.hosts[0].name, "client");
        assert_eq!(symbols.hosts[0].ip.as_deref(), Some("10.0.0.10"));
        assert_eq!(symbols.hosts[0].derived_mac, "00:00:00:00:00:01");
        assert_eq!(symbols.hosts[1].derived_mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(symbols.flows.len(), 1);
        assert_eq!(symbols.flows[0].name, "web");
        assert_eq!(symbols.flows[0].params.len(), 2);
        assert_eq!(symbols.flows[0].params[0].name, "c");
        assert!(symbols.capture.is_some());

        let lang = get_frasm_language_data_model();
        assert_eq!(lang.protocols.len(), 1175);
        assert_eq!(lang.prelude_flows.len(), 16);
        assert!(lang.prelude_flows.iter().any(|f| f.name == "ping"));
        assert!(lang.prelude_flows.iter().any(|f| f.name == "tcpreset"));
        assert!(!lang.prelude_flows.iter().any(|f| f.name == "ping4"));
        assert!(lang.universal_modifiers.contains(&"wait"));
        assert!(lang.structural_keywords.contains(&"capture"));
        assert!(lang.time_units.contains(&"ms"));
        assert!(lang.time_units.contains(&"h"));
        assert!(lang.time_units.contains(&"d"));

        let mdns = lang
            .protocols
            .iter()
            .find(|proto| proto.keyword == "mdns")
            .expect("mdns protocol metadata must exist");
        assert_eq!(mdns.default_transport, "UDP");
        assert_eq!(mdns.default_port, Some(5353));
        assert_eq!(mdns.transports, vec!["sctp", "dccp", "udplite"]);
    }

    /// Verifies that corrupt or empty capture inputs return a structured [`ReversePcapError`] without panicking.
    #[test]
    fn test_reverse_pcap_rejects_corrupt_bytes_without_panicking() {
        for bad in [&b""[..], &b"xyz"[..], &b"not a pcap capture"[..]] {
            let err = reverse_pcap_to_result(bad).expect_err("must reject invalid capture bytes");
            assert!(!err.success);
            assert!(!err.error.is_empty());
            assert_eq!(err.error, err.message);
        }
    }

    /// Verifies `compile_frasm_to_pcap` classic libpcap magic bytes (usec & nsec) and AST `PacketPreview.protocol`.
    #[test]
    fn test_compile_frasm_to_pcap_classic_magic_and_ast_protocol_labels() {
        let usec_src = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture {\n    a -> b http2 ping streamid 0 wait 5ms\n    a <- b websocket text payload \"ok\" wait 5ms\n}";
        let pcap_bytes = compile_frasm_to_pcap(usec_src).expect("compile classic .pcap");
        assert!(pcap_bytes.len() > 40);
        assert!(
            matches!(
                &pcap_bytes[0..4],
                [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4]
            ),
            "expected classic microsecond libpcap magic bytes, got {:02x?}",
            &pcap_bytes[0..4]
        );

        let previews = inspect_frasm_to_previews(usec_src).expect("inspect previews");
        assert_eq!(previews.len(), 2);
        assert_eq!(previews[0].protocol, "HTTP2");
        assert_eq!(previews[1].protocol, "WEBSOCKET");
        let reversed = reverse_pcap_to_result(&pcap_bytes).expect("reverse classic .pcap");
        assert_eq!(reversed.packet_count, 2);

        let nsec_src = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture {\n    a -> b icmp wait 500ns\n    a <- b icmp\n}";
        let nsec_bytes = compile_frasm_to_pcap(nsec_src).expect("compile nanosecond .pcap");
        assert!(
            matches!(
                &nsec_bytes[0..4],
                [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]
            ),
            "expected classic nanosecond libpcap magic bytes, got {:02x?}",
            &nsec_bytes[0..4]
        );
    }

    /// Verifies frame dissection delegation (`frameassembly::inspect::summarize_frame`),
    /// `compile_frasm_to_pcapng_bytes` NRB/comment metadata, and reverse roundtrips on L2/L3/L7 protocols.
    #[test]
    fn test_v330_inspect_delegation_pcapng_metadata_and_reverse() {
        let src = "host h1 { ip 10.10.0.1 mac 00:11:22:33:44:01 }\n\
                   host h2 { ip 10.10.0.2 mac 00:11:22:33:44:02 }\n\
                   capture {\n\
                       h1 -> h2 pppoe comment \"pppoe pdi\" wait 5ms\n\
                       h1 -> h2 profinet wait 5ms\n\
                       h1 -> h2 ngap comment \"5g ngap\" wait 5ms\n\
                       copies 2 {\n\
                           h1 -> h2 llmnr wait 2ms\n\
                       }\n\
                   }";
        assert!(validate_frasm_to_diagnostics(src).is_empty());

        let previews = inspect_frasm_to_previews(src).expect("inspect protocols");
        assert_eq!(previews.len(), 5);
        assert_eq!(previews[0].protocol, "PPPOE");
        assert!(previews[0].summary.contains("PPPoE"));
        assert_eq!(previews[1].protocol, "PROFINET");
        assert!(previews[1].summary.contains("PROFINET"));
        assert_eq!(previews[2].protocol, "NGAP");
        assert_eq!(previews[3].protocol, "LLMNR");
        assert_eq!(previews[4].protocol, "LLMNR");

        let pcapng = compile_frasm_to_pcapng_bytes(src).expect("compile pcapng");
        assert_eq!(&pcapng[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        assert!(pcapng.windows(9).any(|w| w == b"pppoe pdi"));
        assert!(pcapng.windows(7).any(|w| w == b"5g ngap"));

        let reversed = reverse_pcap_to_result(&pcapng).expect("reverse pcapng");
        assert_eq!(reversed.packet_count, 5);
        assert!(reversed.frasm.contains("pppoe"));
        assert!(reversed.frasm.contains("ngap"));
        assert!(reversed.frasm.contains("llmnr"));

        let srv6_src = "host v6a { ip 2001:db8::1 mac 00:11:22:33:44:11 }\n\
                        host v6b { ip 2001:db8::2 mac 00:11:22:33:44:22 }\n\
                        capture { v6a -> v6b srv6 }";
        let srv6_previews = inspect_frasm_to_previews(srv6_src).expect("inspect srv6");
        assert_eq!(srv6_previews.len(), 1);
        assert_eq!(srv6_previews[0].protocol, "SRV6");
        assert_eq!(srv6_previews[0].source_dest, "2001:db8::1 -> 2001:db8::2");
        assert!(srv6_previews[0].summary.contains("SRv6"));

        let mctp_src = "host bmc { mac 02:00:00:00:00:01 }\nhost nic { mac 02:00:00:00:00:02 }\ncapture { bmc -> nic pldm }";
        let mctp_previews = inspect_frasm_to_previews(mctp_src).expect("inspect mctp pldm");
        assert_eq!(mctp_previews.len(), 1);
        assert_eq!(mctp_previews[0].protocol, "PLDM");
        assert!(
            mctp_previews[0].source_dest.starts_with("EID "),
            "expected LINUX_SLL2 MCTP EID endpoints, got {}",
            mctp_previews[0].source_dest
        );
        assert!(mctp_previews[0].summary.contains("PLDM"));
    }

    /// Verifies that oversized browser inputs exceeding [`MAX_WASM_SOURCE_BYTES`] and
    /// [`MAX_WASM_PCAP_BYTES`] return structured diagnostics or errors without panicking.
    #[test]
    fn test_wasm_input_size_caps_return_structured_errors() {
        let oversized_source = "a".repeat(MAX_WASM_SOURCE_BYTES + 1);
        let diagnostics = validate_frasm_to_diagnostics(&oversized_source);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].start_line, 0);
        assert_eq!(diagnostics[0].start_col, 0);
        assert!(
            diagnostics[0]
                .message
                .contains("exceeds maximum supported WebAssembly size")
        );
        assert!(diagnostics[0].help.is_some());

        assert!(inspect_frasm_to_previews(&oversized_source).is_err());
        assert!(compile_frasm_to_pcap(&oversized_source).is_err());
        assert!(compile_frasm_to_pcapng_bytes(&oversized_source).is_err());
        let oversized_syms = analyze_frasm_symbols_data(&oversized_source);
        assert!(oversized_syms.hosts.is_empty());
        assert!(oversized_syms.flows.is_empty());
        assert!(oversized_syms.capture.is_none());

        // Partial byte span inside an astral UTF-8 emoji expands to enclose the full scalar.
        let emoji_src = "🔥\r\n";
        assert_eq!(non_empty_end_byte(emoji_src, 0, 1), 4);
        assert_eq!(byte_offset_to_utf16_line_col(emoji_src, 5), (1, 0));
        assert_eq!(byte_offset_to_utf16_line_col(emoji_src, 6), (1, 0));

        // Leading UTF-8 BOM must not prevent symbol extraction or skew UTF-16 columns.
        let bom_src = "\u{feff}host h1 { ip 10.0.0.1 }\r\ncapture { h1 -> h1 icmp }";
        let bom_syms = analyze_frasm_symbols_data(bom_src);
        assert_eq!(bom_syms.hosts.len(), 1);
        assert_eq!(bom_syms.hosts[0].name, "h1");
        assert_eq!(bom_syms.hosts[0].selection_range.start_col, 6);
        assert!(bom_syms.capture.is_some());

        let oversized_pcap = vec![0u8; MAX_WASM_PCAP_BYTES + 1];
        let rev_err =
            reverse_pcap_to_result(&oversized_pcap).expect_err("reject oversized capture");
        assert!(!rev_err.success);
        assert!(
            rev_err
                .error
                .contains("exceeds maximum supported WebAssembly size")
        );
        assert_eq!(rev_err.error, rev_err.message);
    }

    /// Verifies v4.0.0 warning mapping, `copies` zero-warning exact cloning, seeded determinism,
    /// lazy paged inspection, virtual multi-module projects (`config { modules { ... } }`),
    /// standalone libraries, `ip random [<cidr>]` / `mac` alias symbols, and 0-arg / 15-type flows.
    #[test]
    fn test_v4_warnings_seeds_paging_and_virtual_projects() {
        let copies_src = "host a { ipv4 10.0.0.1 }\n\
                          host b { ipv4 10.0.0.2 }\n\
                          capture {\n\
                              copies 2 {\n\
                                  a -> b tcp syn\n\
                              }\n\
                          }";
        assert!(validate_frasm_to_diagnostics(copies_src).is_empty());
        assert!(compile_frasm_to_pcapng_bytes(copies_src).is_ok());

        let mut synth_diags = Vec::new();
        let synth_warn = CompilerWarning {
            file: None,
            message: "synthetic warning".to_string(),
            span: (0, 4),
            help: None,
        };
        push_compiler_warning(copies_src, None, &synth_warn, &mut synth_diags);
        assert_eq!(synth_diags.len(), 1);
        assert_eq!(synth_diags[0].severity, "warning");

        let rand_src = "host c { ip random 198.51.100.0/24 mac random }\n\
                        host s { ipv4 10.0.0.2 mac c }\n\
                        capture {\n\
                            c -> s udp payload random\n\
                        }";
        let run_a1 = compile_frasm_to_pcapng_bytes_with_seed(rand_src, Some(42)).expect("seed 42a");
        let run_a2 = compile_frasm_to_pcapng_bytes_with_seed(rand_src, Some(42)).expect("seed 42b");
        let run_b = compile_frasm_to_pcapng_bytes_with_seed(rand_src, Some(99)).expect("seed 99");
        assert_eq!(run_a1, run_a2);
        assert_ne!(run_a1, run_b);

        let pcap_a1 =
            compile_frasm_to_pcap_with_seed_bytes(rand_src, Some(42)).expect("pcap seed 42a");
        let pcap_a2 =
            compile_frasm_to_pcap_with_seed_bytes(rand_src, Some(42)).expect("pcap seed 42b");
        assert_eq!(pcap_a1, pcap_a2);

        let paged_src = "host h1 { ipv4 10.0.0.1 }\n\
                         host h2 { ipv4 10.0.0.2 }\n\
                         capture {\n\
                             iterations 5 {\n\
                                 h1 -> h2 icmp echorequest wait 1ms\n\
                             }\n\
                         }";
        let page = inspect_frasm_paged_data(paged_src, 2, 2, Some(7)).expect("paged previews");
        assert_eq!(page.total_packets, 5);
        assert_eq!(page.previews.len(), 2);
        assert_eq!(page.previews[0].index, 3);
        assert_eq!(page.previews[1].index, 4);
        assert!(!page.previews[0].hex.is_empty());

        let mut vfiles = BTreeMap::new();
        vfiles.insert(
            "lib/hosts.frasm".to_string(),
            "host remote { ipv4 10.0.0.2 }".to_string(),
        );
        let entry = "config { modules { \"lib/hosts\" } }\n\
                     host local { ipv4 10.0.0.1 }\n\
                     capture { local -> remote icmp echorequest }";
        assert!(
            validate_frasm_project_to_diagnostics("main.frasm", entry, &vfiles, false).is_empty()
        );
        assert!(
            validate_frasm_project_to_diagnostics(
                "hosts.frasm",
                "host remote { ipv4 10.0.0.2 }",
                &BTreeMap::new(),
                true
            )
            .is_empty()
        );
        let proj_ng = compile_frasm_project_to_pcapng_bytes("main.frasm", entry, &vfiles, Some(1))
            .expect("project pcapng");
        assert_eq!(&proj_ng[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        let proj_pcap = compile_frasm_project_to_pcap_bytes("main.frasm", entry, &vfiles, Some(1))
            .expect("project pcap");
        assert!(proj_pcap.len() > 24);

        let mut bad_files = BTreeMap::new();
        bad_files.insert(
            "lib/bad.frasm".to_string(),
            "host remote { ipv4 10.0.0.2 }\nhost dup { ipv4 10.0.0.3 }".to_string(),
        );
        let dup_entry = "config { modules { \"lib/bad.frasm\" } }\n\
                         host dup { ipv4 10.0.0.4 }\n\
                         capture { dup -> remote icmp }";
        let proj_errs =
            validate_frasm_project_to_diagnostics("main.frasm", dup_entry, &bad_files, false);
        assert_eq!(proj_errs.len(), 1);
        assert_eq!(proj_errs[0].severity, "error");
        assert!(proj_errs[0].file.is_some());

        let sym_src = "host scanner { ip random 198.51.100.0/24 mac random }\n\
                       host v4rand { ip random mac scanner }\n\
                       host v6rand { ipv6 random }\n\
                       host plain { ipv4 10.0.0.10 }\n\
                       flow healthcheck() { ping(scanner, v4rand) }\n\
                       flow probe(protocol p, duration d, string s) { plain -> v4rand p wait d }\n\
                       capture { healthcheck() }";
        let syms = analyze_frasm_symbols_data(sym_src);
        assert_eq!(syms.hosts.len(), 4);
        assert_eq!(
            syms.hosts[0].ip.as_deref(),
            Some("random (198.51.100.0/24)")
        );
        assert_eq!(syms.hosts[0].derived_mac, "random (02:xx:xx:xx:xx:xx)");
        assert_eq!(syms.hosts[1].ip.as_deref(), Some("random (10.0.0.0/24)"));
        assert_eq!(syms.hosts[1].derived_mac, "alias -> scanner");
        assert_eq!(syms.hosts[2].ip.as_deref(), Some("random (fd00::/64)"));
        assert_eq!(syms.hosts[3].derived_mac, "00:00:00:00:00:04");
        assert_eq!(syms.flows.len(), 2);
        assert!(syms.flows[0].params.is_empty());
        assert_eq!(syms.flows[1].params.len(), 3);
        assert_eq!(syms.flows[1].params[0].name, "p");
        assert_eq!(syms.flows[1].params[1].name, "d");
        assert_eq!(syms.flows[1].params[2].name, "s");
        assert!(syms.capture.is_some());
    }
}
