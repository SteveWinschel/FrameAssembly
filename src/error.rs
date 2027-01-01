//! Structured compiler error definitions and rich diagnostic reporting for FrameAssembly.
//!
//! This module defines the [`CompilerError`] enumeration covering all failure modes across the
//! compilation pipeline: unrecognized character and symbol errors (`LexError`), grammar and
//! keyword errors (`ParseError`), networking rule validation errors (`SemanticError`), and
//! wire-level PCAP emission failures (`BackendError`). Each source-level error integrates with
//! [`miette`] to render file-named source spans and plain-English remediation hints tailored for
//! network technicians and engineers.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use miette::{Diagnostic, LabeledSpan, SourceSpan};

/// Extracts the offending text slice from `src` for a `(start, len)` byte span.
fn slice_at_span(src: &str, span: (usize, usize)) -> &str {
    let start = span.0.min(src.len());
    let end = span.0.saturating_add(span.1).min(src.len());
    src.get(start..end).unwrap_or("")
}

/// Produces a plain-English explanation of an unrecognized character or symbol for [`CompilerError::LexError`].
fn lex_error_summary(src: &str, span: (usize, usize)) -> String {
    let snippet = slice_at_span(src, span);
    let rest = src.get(span.0.min(src.len())..).unwrap_or("");
    if rest.starts_with('#') {
        "Failed to parse token '#': comments in .frasm start with '//', not '#'".to_string()
    } else if rest.starts_with("/*") {
        "Failed to parse token '/*': block comments are not supported in .frasm (use '//' instead)"
            .to_string()
    } else if rest.starts_with("*/") {
        "Failed to parse token '*/': block comments are not supported in .frasm (use '//' instead)"
            .to_string()
    } else if rest.starts_with("..=") {
        "Failed to parse token '..=': ranges in .frasm are inclusive with '..' (not '..=')"
            .to_string()
    } else if rest.starts_with('"') {
        "Failed to parse unclosed string literal: missing closing '\"' before end of line"
            .to_string()
    } else if rest.starts_with('\'') {
        alloc::format!(
            "Failed to parse token '{}': single quotes are not used for text strings in .frasm (use double quotes \"...\" instead)",
            snippet
        )
    } else if rest.starts_with('\u{00a0}') {
        "Failed to parse non-breaking space (\\u{00a0}): invisible non-ASCII whitespace is not valid in .frasm"
            .to_string()
    } else if rest.starts_with('\u{200b}') {
        "Failed to parse zero-width space (\\u{200b}): invisible Unicode character is not valid in .frasm"
            .to_string()
    } else if rest.starts_with("-->")
        || rest.starts_with("<--")
        || rest.starts_with("=>")
        || rest.starts_with(['\u{2192}', '\u{2190}'])
    {
        let arrow_symbol = if rest.starts_with("-->") {
            "-->"
        } else if rest.starts_with("<--") {
            "<--"
        } else if rest.starts_with("=>") {
            "=>"
        } else {
            snippet
        };
        alloc::format!(
            "Failed to parse arrow '{}': use ASCII '->' or '<-' for packet direction arrows",
            arrow_symbol
        )
    } else if rest.starts_with('/')
        && rest
            .as_bytes()
            .get(1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        alloc::format!(
            "Failed to parse token '{}': subnet masks (CIDR notation) are not used in host or ip declarations",
            snippet
        )
    } else if rest.starts_with('/') {
        alloc::format!(
            "Failed to parse unquoted path '{}': URIs and file paths must be wrapped in double quotes",
            snippet
        )
    } else if rest.starts_with('.') {
        "Failed to parse unquoted '.': domain names, hostnames, and text values must be wrapped in double quotes"
            .to_string()
    } else if rest.starts_with(['\u{201c}', '\u{201d}', '\u{2018}', '\u{2019}']) {
        alloc::format!(
            "Failed to parse curly quote '{}': smart quotes are not valid in .frasm (use straight double quotes \"...\")",
            snippet
        )
    } else if rest.starts_with(['\u{2013}', '\u{2014}']) {
        alloc::format!(
            "Failed to parse dash '{}': use ASCII '->' or '<-' for packet direction arrows",
            snippet
        )
    } else if rest.starts_with('=') || rest.starts_with(':') {
        let symbol_char = rest.chars().next().unwrap_or('=');
        alloc::format!(
            "Failed to parse token '{}': assignment symbol '{}' is not used between keywords and values in .frasm",
            symbol_char,
            symbol_char
        )
    } else if rest.starts_with('[') || rest.starts_with(']') {
        let symbol_char = rest.chars().next().unwrap_or('[');
        alloc::format!(
            "Failed to parse token '{}': square brackets '[' and ']' are not used in .frasm",
            symbol_char
        )
    } else if rest.starts_with(';') {
        "Failed to parse token ';': semicolons are not needed at the end of lines in .frasm"
            .to_string()
    } else if rest.starts_with('+') {
        "Failed to parse token '+': relative delay prefixes like '+5ms' are not used in .frasm"
            .to_string()
    } else if snippet.is_empty() {
        "Failed to parse token".to_string()
    } else {
        alloc::format!("Failed to parse token '{}'", snippet)
    }
}

/// Detects whether `src` appears to be a foreign `.fasm` assembly file (such as x86 Flat Assembler
/// or FPGA FASM bitstream configuration) rather than a FrameAssembly `.frasm` network packet specification.
///
/// Returns `Some("an x86 Flat Assembler")` or `Some("an FPGA FASM")` if foreign signatures
/// are identified and the input lacks canonical FrameAssembly `flow` and `capture` structure.
pub fn detect_foreign_fasm(src: &str) -> Option<&'static str> {
    // If the file already contains clear FrameAssembly host/flow and capture constructs, it is not foreign.
    let has_capture = src.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower == "capture" || lower.starts_with("capture ") || lower.starts_with("capture{")
    });
    let has_config = src.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower == "config" || lower.starts_with("config ") || lower.starts_with("config{")
    });
    let has_flow = src.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower.starts_with("flow ") || lower.starts_with("flow(")
    });
    let has_host = src.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower.starts_with("host ") || lower.starts_with("host{")
    });
    if has_capture && (has_flow || has_host || has_config) {
        return None;
    }

    let mut has_semicolon_comment = false;
    let mut has_x86_directive = false;
    let mut has_hash_comment = false;
    let mut has_fpga_tile = false;
    let mut has_dot_tile_feature = false;

    let fpga_tiles = [
        "CLB", "LUT", "IOB", "INT_L", "INT_R", "BRAM", "DSP", "SLICE",
    ];

    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with(';') {
            has_semicolon_comment = true;
        }
        if trimmed.starts_with('#') {
            has_hash_comment = true;
        }

        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("FORMAT ")
            || upper.starts_with("SECTION ")
            || upper.starts_with("SEGMENT ")
            || upper.starts_with("USE16")
            || upper.starts_with("USE32")
            || upper.starts_with("USE64")
            || upper.starts_with("ORG ")
            || upper.starts_with("ENTRY ")
            || (upper.starts_with("INCLUDE ") && (trimmed.contains('\'') || trimmed.contains('"')))
        {
            has_x86_directive = true;
        }

        for tile in &fpga_tiles {
            if upper.contains(tile) {
                has_fpga_tile = true;
                if trimmed.contains('.') && (trimmed.contains('[') || trimmed.contains('=')) {
                    has_dot_tile_feature = true;
                }
                break;
            }
        }
    }

    if has_x86_directive
        || (has_semicolon_comment && !has_flow && !has_capture && !has_host && !has_config)
    {
        return Some("an x86 Flat Assembler");
    }

    if has_fpga_tile
        && (has_hash_comment || has_dot_tile_feature)
        && !has_flow
        && !has_capture
        && !has_host
        && !has_config
    {
        return Some("an FPGA FASM");
    }

    // Standalone library files omit `capture { ... }` and declare `config`, `host`, or `flow`.
    if has_flow || has_host || has_config {
        return None;
    }

    None
}

/// Produces a plain-English remediation hint for [`CompilerError::LexError`].
fn lex_error_help(src: &str, span: (usize, usize)) -> String {
    if let Some(kind) = detect_foreign_fasm(src) {
        return alloc::format!(
            "This file appears to be {} file, not a FrameAssembly network packet specification. FrameAssembly files declare host {{ ip ... }}, flow(...), and capture {{ ... }} blocks to compile network traffic into .pcap/.pcapng captures. See https://frameassembly-lang.dev/learn for syntax and examples.",
            kind
        );
    }

    let snippet = slice_at_span(src, span);
    let rest = src.get(span.0.min(src.len())..).unwrap_or("");
    if rest.starts_with('#') {
        "Comments use '//': replace '#' with '//' (for example: // Define client and server hosts)."
            .to_string()
    } else if rest.starts_with("/*") || rest.starts_with("*/") {
        "Start each comment line with '//' instead of wrapping comments in '/* ... */'.".to_string()
    } else if rest.starts_with("..=") {
        "Range bounds are already inclusive with '..': replace '..=' with '..'.".to_string()
    } else if rest.starts_with('"') {
        "Add a closing double quote '\"' on the same line (multi-line text uses '\\n' escapes inside \"...\").".to_string()
    } else if rest.starts_with('\'') {
        "Wrap text strings in double quotes instead of single quotes (for example: uri \"/index.html\" or user \"admin\").".to_string()
    } else if rest.starts_with('\u{00a0}') {
        "Replace the non-breaking space (\\u{00a0}) with a normal ASCII space ' '.".to_string()
    } else if rest.starts_with('\u{200b}') {
        "Remove the invisible zero-width space (U+200B / \\u{200b}) character copied from rich text.".to_string()
    } else if rest.starts_with("-->") {
        "Use a two-character ASCII arrow: replace '-->' with '->'.".to_string()
    } else if rest.starts_with("<--") {
        "Use a two-character ASCII arrow: replace '<--' with '<-'.".to_string()
    } else if rest.starts_with("=>") {
        "Use an ASCII packet arrow: replace '=>' with '->'.".to_string()
    } else if rest.starts_with('\u{2192}') {
        "Use an ASCII packet arrow: replace '\u{2192}' with '->'.".to_string()
    } else if rest.starts_with('\u{2190}') {
        "Use an ASCII packet arrow: replace '\u{2190}' with '<-'.".to_string()
    } else if rest.starts_with('/')
        && rest
            .as_bytes()
            .get(1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        "Remove the CIDR prefix length and write a plain IP address (for example: ip 10.0.0.1 instead of ip 10.0.0.1/24).".to_string()
    } else if rest.starts_with('/') {
        let example_path = if snippet.len() > 1 {
            snippet
        } else {
            "/index.html"
        };
        alloc::format!(
            "Wrap the path or URI in double quotes (for example: uri \"{}\").",
            example_path
        )
    } else if rest.starts_with('.') {
        "Wrap domain names, hostnames, and text strings in double quotes (for example: qname \"example.com\" or hosthdr \"api.local\").".to_string()
    } else if rest.starts_with(['\u{201c}', '\u{201d}', '\u{2018}', '\u{2019}']) {
        "Replace curly smart quotes (“...” or ‘...’) with straight ASCII double quotes (\"...\")."
            .to_string()
    } else if rest.starts_with(['\u{2013}', '\u{2014}']) {
        "Replace Unicode en/em dashes ('–' or '—') with ASCII packet arrows '->' or '<-'."
            .to_string()
    } else if rest.starts_with('=') || rest.starts_with(':') {
        "Separate keywords and values with a space instead of '=' or ':' (for example: ip 10.0.0.1 or dstport 443).".to_string()
    } else if rest.starts_with('[') || rest.starts_with(']') {
        "Write TCP flags as space-separated words without brackets (for example: tcp syn ack) and place delays at the end of the line (wait 5ms).".to_string()
    } else if rest.starts_with(';') {
        "Remove the ';' at the end of the line — statements end automatically at the newline."
            .to_string()
    } else if rest.starts_with('+') {
        "Put 'wait <duration>' at the end of the packet statement instead (for example: c -> s tcp syn ack wait 5ms).".to_string()
    } else {
        "Check for unsupported punctuation or typos. See https://frameassembly-lang.dev/learn and https://frameassembly-lang.dev/docs for valid .frasm syntax and examples.".to_string()
    }
}

/// Produces a plain-English remediation hint for [`CompilerError::ParseError`].
fn parse_error_help(message: &str, src: &str, span: (usize, usize)) -> String {
    if let Some(kind) = detect_foreign_fasm(src) {
        return alloc::format!(
            "This file appears to be {} file, not a FrameAssembly network packet specification. FrameAssembly files declare host {{ ip ... }}, flow(...), and capture {{ ... }} blocks to compile network traffic into .pcap/.pcapng captures. See https://frameassembly-lang.dev/learn for syntax and examples.",
            kind
        );
    }

    let raw = slice_at_span(src, span);
    if raw.eq_ignore_ascii_case("compile") {
        return alloc::format!(
            "The top-level block is now 'capture {{ ... }}': replace '{}' with 'capture'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("repeat") {
        return alloc::format!(
            "Use 'copies' for exact byte copies or 'iterations' to re-run lines with live state: replace '{}' with 'copies'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("iterate") || raw.eq_ignore_ascii_case("loop") {
        return alloc::format!(
            "Unknown keyword '{}' (use 'iterations' to re-run lines, or 'copies' for exact byte copies): replace '{}' with 'iterations'.",
            raw,
            raw
        );
    }
    if raw.eq_ignore_ascii_case("sweep")
        || raw.eq_ignore_ascii_case("swoop")
        || raw.eq_ignore_ascii_case("implicitsweep")
    {
        return "Ranges 'a..b' work directly on frame statements and flow calls without a 'sweep { ... }' block or 'implicitsweep' directive.".to_string();
    }
    if raw.eq_ignore_ascii_case("maxmtu") {
        return alloc::format!(
            "The MTU directive inside config {{ ... }} is now 'mtu': replace '{}' with 'mtu'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("randomseed") {
        return "Move PRNG settings into 'config { random { seed <u64> } }'.".to_string();
    }
    if raw.eq_ignore_ascii_case("randomip") {
        return "Move random IP pools into 'config { random { ip <cidr> } }'.".to_string();
    }
    if raw.eq_ignore_ascii_case("randomwait") {
        return "Move random wait bounds into 'config { random { wait <min>..<max> } }'."
            .to_string();
    }
    if raw.eq_ignore_ascii_case("randompayloadlength")
        || raw.eq_ignore_ascii_case("randompayloadlenght")
    {
        return "Move random payload bounds into 'config { random { payload <min>..<max> } }'."
            .to_string();
    }
    if matches!(
        raw.to_ascii_lowercase().as_str(),
        "defaultwait" | "defaultttl" | "defaultsrcport" | "defaultwindow" | "defaultipid"
    ) {
        return "Move capture-wide defaults into 'config { defaults { wait ... ttl ... srcport ... win ... ipid ... } }' (no per-protocol overrides).".to_string();
    }
    if raw.eq_ignore_ascii_case("perhost") {
        return alloc::format!(
            "Use 'host' inside defaults {{ ... }}: replace '{}' with 'host'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("perconnection") {
        return alloc::format!(
            "Use 'session' inside defaults {{ ... }}: replace '{}' with 'session'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("perpacket") {
        return alloc::format!(
            "Use 'packet' inside defaults {{ ... }}: replace '{}' with 'packet'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("static") {
        return alloc::format!(
            "Strict parameter typing is now 'typing explicit': replace '{}' with 'explicit'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("text") && message.contains("flow") {
        return alloc::format!(
            "Flow text parameter type is now 'string': replace '{}' with 'string'.",
            raw
        );
    }
    if raw.eq_ignore_ascii_case("time") && message.contains("flow") {
        return alloc::format!(
            "Flow duration parameter type is now 'duration': replace '{}' with 'duration'.",
            raw
        );
    }
    if matches!(raw.to_ascii_lowercase().as_str(), "use" | "std" | "import") {
        return "All 16 built-in standard-library flows load automatically without 'use'/'std'; import local .frasm files with 'config { modules { ... } }'.".to_string();
    }
    if raw.eq_ignore_ascii_case("ping4") || raw.eq_ignore_ascii_case("ping6") {
        return alloc::format!(
            "IPv4 and IPv6 ping are unified as dual-stack 'ping': replace '{}' with 'ping'.",
            raw
        );
    }
    if raw == "..=" {
        return "Range bounds are already inclusive with '..': replace '..=' with '..'."
            .to_string();
    }
    if message.contains("non-zero host bits")
        && let Some(pos) = message.find("replace '")
    {
        return alloc::format!(
            "Zero the CIDR host bits to specify the network address: {}.",
            message[pos..].trim_end_matches('.')
        );
    }
    if message.contains("'host'") && message.contains("'session'") && message.contains("'packet'") {
        return "Random default directives require a granularity keyword: append 'host', 'session', or 'packet' (for example: win random session).".to_string();
    }
    let snippet = raw.to_ascii_lowercase();
    if (!matches!(snippet.as_str(), "vlan_id" | "inner_vlan_id") || message.contains("'fip'"))
        && let Some(suggested_keyword) = crate::lexer::suggest_normalized_keyword(raw)
    {
        return alloc::format!(
            "Unknown keyword '{}': replace '{}' with '{}'.",
            raw,
            raw,
            suggested_keyword
        );
    }
    if matches!(snippet.as_str(), "port" | "ports") {
        "Specify 'dstport <port>' for destination port or 'srcport <port>' for source port (for example: tcp syn dstport 443).".to_string()
    } else if matches!(snippet.as_str(), "tds") {
        alloc::format!(
            "FrameAssembly uses 'mssql' for Microsoft SQL Server TDS: replace '{}' with 'mssql'.",
            raw
        )
    } else if matches!(snippet.as_str(), "rfb") {
        alloc::format!(
            "FrameAssembly uses 'vnc' for Remote Framebuffer (VNC): replace '{}' with 'vnc'.",
            raw
        )
    } else if matches!(snippet.as_str(), "skinny") {
        alloc::format!(
            "FrameAssembly uses 'sccp' for Cisco Skinny (SCCP): replace '{}' with 'sccp'.",
            raw
        )
    } else if matches!(snippet.as_str(), "knx") {
        alloc::format!(
            "FrameAssembly uses 'knxnetip' for KNXnet/IP: replace '{}' with 'knxnetip'.",
            raw
        )
    } else if matches!(snippet.as_str(), "sport" | "source_port" | "sourceport") {
        alloc::format!(
            "Use 'srcport <port>' for the source port: replace '{}' with 'srcport'.",
            raw
        )
    } else if matches!(
        snippet.as_str(),
        "dport" | "dest_port" | "destport" | "destination_port"
    ) {
        alloc::format!(
            "Use 'dstport <port>' for the destination port: replace '{}' with 'dstport'.",
            raw
        )
    } else if matches!(
        snippet.as_str(),
        "ackno" | "ack_number" | "acknumber" | "acknowledgment"
    ) {
        alloc::format!(
            "Use 'acknum <number>' for the TCP acknowledgment number: replace '{}' with 'acknum'.",
            raw
        )
    } else if message.contains("did you mean 'acknum") || message.contains("Did you mean 'acknum") {
        "Use 'ack' alone as a TCP flag, and use 'acknum <number>' to set the TCP acknowledgment number (for example: tcp ack acknum 100).".to_string()
    } else if message.contains("missing a protocol keyword") {
        "Add one of FrameAssembly's 1,175 protocol keywords after the endpoints — for example: 'c -> s tcp syn', 'c -> s udp payload \"hello\"', or 'c -> s http get uri \"/\"'.".to_string()
    } else if message.contains("time unit") || message.contains("wait duration") {
        "Attach a lowercase time unit directly to the integer: 'ns', 'us', 'ms', 's', 'm', 'h', or 'd' (for example: wait 5ms).".to_string()
    } else if message.contains("Declare a host block first") {
        "Declare endpoints at the top of the file (e.g. 'host client { ip 10.0.0.1 }') and reference the host or parameter name in flows and capture.".to_string()
    } else if matches!(snippet.as_str(), "hoplimit" | "hop_limit" | "hlim") {
        alloc::format!(
            "Use 'ttl <value>' for both IPv4 Time-to-Live and IPv6 Hop Limit: replace '{}' with 'ttl'.",
            raw
        )
    } else if message.contains("Hop Limit") {
        "Use 'ttl <value>' for both IPv4 Time-to-Live and IPv6 Hop Limit (for example: ttl 64 or ttl 255).".to_string()
    } else if matches!(
        snippet.as_str(),
        "tos" | "traffic_class" | "trafficclass" | "tclass"
    ) {
        "Use 'dscp <0..63>' and optional 'ecn <0..3>' to set IPv4 TOS / IPv6 Traffic Class bits (for example: dscp 46).".to_string()
    } else if matches!(snippet.as_str(), "cos" | "dot1p") {
        "Use 'vlan <id> pcp <0..7>' to set the Layer 2 802.1p Class of Service priority."
            .to_string()
    } else if matches!(
        snippet.as_str(),
        "vlan_id" | "vlanid" | "vid" | "svlan" | "cvlan" | "outer_vlan" | "outervlan"
    ) || message.contains("innervlan")
    {
        "Use 'vlan 100' for single 802.1Q tagging, or 'qinq 100 innervlan 200' for 802.1ad double tagging.".to_string()
    } else if message.contains("hosthdr") {
        "Inside an http statement, use 'hosthdr \"example.com\"' to set the HTTP Host header ('host' is reserved for declaring network endpoints).".to_string()
    } else if message.contains("missing a required 'ip")
        || message.contains("must specify at least an 'ip <address>' or 'mac <address>'")
    {
        "Add 'ip <address>', 'ipv4 <address|random>', 'ipv6 <address|random>', and/or 'mac <address|random|other_host>' inside the host block.".to_string()
    } else if message.contains("missing its endpoint parameter list") {
        "Add endpoint parameter names in parentheses after the flow name — for example: flow my_flow(c, s) { c -> s tcp syn }.".to_string()
    } else if message.contains("missing 'capture") || message.contains("duplicate 'capture'") {
        "Entry .frasm files must contain exactly one capture { ... } block (standalone library files omit capture { ... }).".to_string()
    } else if message.contains("outside a flow block") {
        "Move packet statements ('a -> b ...') inside a flow name(a, b) { ... } block (then call name(host1, host2) inside capture { ... }) or place inline packet statements directly inside capture { ... }.".to_string()
    } else {
        "Ensure the syntax matches the expected grammar. See https://frameassembly-lang.dev/learn and https://frameassembly-lang.dev/use-cases for .frasm guides and examples.".to_string()
    }
}

/// Produces a plain-English remediation hint for [`CompilerError::SemanticError`].
fn semantic_error_help(message: &str) -> String {
    if message.contains("Mixed IPv4 and IPv6") {
        "Use either two IPv4 hosts or two IPv6 hosts in the same flow call — a single packet cannot have an IPv4 source and an IPv6 destination.".to_string()
    } else if message.contains("requires an 'ip <address>'") {
        alloc::format!(
            "Add 'ip <address>' to the host declaration (for example: host r1 {{ ip 10.0.0.1 mac 00:11:22:33:44:55 }}), or use a Layer 2 protocol ({}).",
            crate::ast::registry::l2_protocol_list()
        )
    } else if message.contains("Multiple protocols") {
        "Write only the highest-layer protocol on each packet line (for example: 'c -> s http get' automatically encapsulates HTTP over TCP port 80; use 'transport tcp' or 'transport udp' on dual-transport protocols like dns or modbus).".to_string()
    } else if message.contains("requires IPv4 endpoints")
        || message.contains("requires IPv6 endpoints")
    {
        "Match the protocol to the host IP version: 'arp' and 'igmp' run over IPv4, while 'ndp' and 'mld' are their IPv6 counterparts.".to_string()
    } else if message.contains("Undefined host") {
        "Declare the host at the top of the file with 'host <name> { ip <address> }' before passing it into a flow call in capture.".to_string()
    } else if message.contains("Undefined flow") {
        "Declare the flow with 'flow <name>(a, b) { ... }' before calling it inside capture."
            .to_string()
    } else if message.contains("pass '") && message.contains("as a flow parameter") {
        "Add the host parameter to the flow signature (for example: flow my_flow(c, s) { ... }) and pass the declared host name inside capture { my_flow(host1, host2) }.".to_string()
    } else if message.contains("Undefined endpoint")
        || message.contains("Unknown caller")
        || message.contains("Unknown callee")
    {
        "Make sure the endpoint name on the packet line matches one of the parameter names listed in 'flow name(param1, param2)' or a declared host.".to_string()
    } else if message.contains("expects") && message.contains("arguments") {
        "Pass the exact number of arguments in 'capture { flow_name(...) }' to match the parameters in 'flow flow_name(...)'.".to_string()
    } else {
        "Check the highlighted field value or endpoint name against protocol limits.".to_string()
    }
}

/// Non-fatal compiler warning emitted alongside a parsed or validated AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerWarning {
    /// Optional source file path owning the warning (`None` for the entry buffer).
    pub file: Option<String>,
    /// Human-readable warning message.
    pub message: String,
    /// Byte offset and length `(start, len)` in the owning file.
    pub span: (usize, usize),
    /// Optional remediation hint or VS Code Quick Fix (`replace '<old>' with '<new>'`).
    pub help: Option<String>,
}

/// Import-site provenance `(importer_file, importer_src, import_span)` attached to [`CompilerError::ModuleError`].
pub type ImportOrigin = (String, String, (usize, usize));

/// Represents all possible errors that can occur during the compilation process.
///
/// This enum implements [`miette::Diagnostic`] for rich terminal diagnostics with filename spans
/// and plain-English troubleshooting hints for network technicians.
#[non_exhaustive]
#[derive(Debug)]
pub enum CompilerError {
    /// Occurs when the lexer encounters an invalid sequence of characters that cannot be tokenized.
    LexError {
        /// The source code snippet.
        src: String,
        /// The byte offset and byte length `(start, len)` of the error.
        span: (usize, usize),
    },

    /// Occurs when the parser encounters a syntax error or unexpected token.
    ParseError {
        /// The parser error message.
        message: String,
        /// The source code snippet.
        src: String,
        /// The byte offset and byte length `(start, len)` of the error.
        span: (usize, usize),
    },

    /// Occurs when the specification is syntactically valid but violates networking or semantic rules.
    SemanticError {
        /// The semantic error message.
        message: String,
        /// The source code snippet.
        src: String,
        /// The byte offset and byte length `(start, len)` of the error.
        span: (usize, usize),
    },

    /// Occurs when loading, merging, or validating an imported `.frasm` module file.
    ModuleError {
        /// File path or virtual module name owning the diagnostic span.
        file: String,
        /// Diagnostic summary message.
        message: String,
        /// Full UTF-8 source text of the offending module file.
        src: String,
        /// Byte offset and length `(start, len)` inside `src`.
        span: (usize, usize),
        /// Optional remediation hint shown in terminal diagnostics and IDE Quick Fixes.
        help: Option<Box<String>>,
        /// Optional `(importer_file, importer_src, import_span)` referencing the importing statement.
        imported_from: Option<Box<ImportOrigin>>,
        /// Cached named source backing [`Diagnostic::source_code`].
        named_source: Box<miette::NamedSource<String>>,
    },

    /// Occurs during the backend PCAP generation (e.g. invalid IP address formatting, missing file access).
    BackendError(String),
}

impl CompilerError {
    /// Constructs a [`CompilerError::ModuleError`] with its cached [`miette::NamedSource`].
    #[must_use]
    pub fn module_error(
        file: impl Into<String>,
        message: impl Into<String>,
        src: impl Into<String>,
        span: (usize, usize),
        help: Option<String>,
        imported_from: Option<ImportOrigin>,
    ) -> Self {
        let file = file.into();
        let src = src.into();
        let named_source = Box::new(miette::NamedSource::new(file.clone(), src.clone()));
        Self::ModuleError {
            file,
            message: message.into(),
            src,
            span,
            help: help.map(Box::new),
            imported_from: imported_from.map(Box::new),
            named_source,
        }
    }

    /// Returns the owning module file name when this error is a [`CompilerError::ModuleError`].
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::ModuleError { file, .. } => Some(file.as_str()),
            _ => None,
        }
    }

    /// Returns the owning source buffer when this error carries source text.
    #[must_use]
    pub fn src(&self) -> Option<&str> {
        match self {
            Self::LexError { src, .. }
            | Self::ParseError { src, .. }
            | Self::SemanticError { src, .. }
            | Self::ModuleError { src, .. } => Some(src.as_str()),
            Self::BackendError(_) => None,
        }
    }
}

impl Diagnostic for CompilerError {
    fn code<'a>(&'a self) -> Option<Box<dyn core::fmt::Display + 'a>> {
        None
    }

    fn help<'a>(&'a self) -> Option<Box<dyn core::fmt::Display + 'a>> {
        match self {
            Self::LexError { src, span } => Some(Box::new(lex_error_help(src, *span))),
            Self::ParseError { message, src, span } => {
                Some(Box::new(parse_error_help(message, src, *span)))
            }
            Self::SemanticError { message, .. } => Some(Box::new(semantic_error_help(message))),
            Self::ModuleError { help, .. } => help.as_ref().map(|text| {
                Box::new(text.as_str().to_string()) as Box<dyn core::fmt::Display + 'a>
            }),
            Self::BackendError(_) => None,
        }
    }

    fn source_code(&self) -> Option<&dyn miette::SourceCode> {
        match self {
            Self::LexError { src, .. }
            | Self::ParseError { src, .. }
            | Self::SemanticError { src, .. } => Some(src),
            Self::ModuleError { named_source, .. } => Some(named_source.as_ref()),
            Self::BackendError(_) => None,
        }
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        match self {
            Self::LexError { span, .. } => {
                Some(Box::new(core::iter::once(LabeledSpan::new_with_span(
                    Some("Invalid token".to_string()),
                    SourceSpan::from(*span),
                ))))
            }
            Self::ParseError { span, .. } => Some(Box::new(core::iter::once(
                LabeledSpan::new_with_span(Some("Here".to_string()), SourceSpan::from(*span)),
            ))),
            Self::SemanticError { span, .. } => {
                Some(Box::new(core::iter::once(LabeledSpan::new_with_span(
                    Some("Error occurred here".to_string()),
                    SourceSpan::from(*span),
                ))))
            }
            Self::ModuleError { file, span, .. } => Some(Box::new(core::iter::once(
                LabeledSpan::new_with_span(Some(file.clone()), SourceSpan::from(*span)),
            ))),
            Self::BackendError(_) => None,
        }
    }
}

/// Strips any repeated leading category prefixes so rendered errors never double-print.
fn strip_error_prefixes<'a>(mut message: &'a str, prefixes: &[&str]) -> &'a str {
    loop {
        let mut stripped = false;
        for prefix in prefixes {
            if let Some(rest) = message.strip_prefix(prefix) {
                message = rest;
                stripped = true;
                break;
            }
        }
        if !stripped {
            return message;
        }
    }
}

impl core::fmt::Display for CompilerError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LexError { src, span } => {
                write!(formatter, "syntax error: {}", lex_error_summary(src, *span))
            }
            Self::ParseError { message, .. } => {
                let clean = strip_error_prefixes(message, &["Syntax error: ", "syntax error: "]);
                write!(formatter, "syntax error: {clean}")
            }
            Self::SemanticError { message, .. } => {
                let clean =
                    strip_error_prefixes(message, &["Semantic error: ", "validation error: "]);
                write!(formatter, "validation error: {clean}")
            }
            Self::ModuleError {
                message,
                imported_from,
                ..
            } => {
                let clean = strip_error_prefixes(
                    message,
                    &["Module error: ", "module error: ", "validation error: "],
                );
                if let Some(imp) = imported_from {
                    write!(formatter, "module error: {clean} (imported from {})", imp.0)
                } else {
                    write!(formatter, "module error: {clean}")
                }
            }
            Self::BackendError(message) => {
                let clean = strip_error_prefixes(message, &["Backend error: ", "compile error: "]);
                write!(formatter, "compile error: {clean}")
            }
        }
    }
}

impl std::error::Error for CompilerError {}

/// Unit tests for foreign `.fasm` detection, keyword typo hints, and diagnostic formatting.
#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies detection of x86 Flat Assembler source files.
    #[test]
    fn test_detect_x86_flat_assembler() {
        let sample1 = "format PE GUI 4.0\nentry start\nsection '.text' code readable executable\nstart:\n  ret\n";
        assert_eq!(detect_foreign_fasm(sample1), Some("an x86 Flat Assembler"));

        let sample2 = "; Flat Assembler source\nuse32\norg 0x100\nmov ax, 0x4c00\nint 0x21\n";
        assert_eq!(detect_foreign_fasm(sample2), Some("an x86 Flat Assembler"));

        let sample3 = "format ELF64 executable\nsegment readable executable\nentry $\n";
        assert_eq!(detect_foreign_fasm(sample3), Some("an x86 Flat Assembler"));
    }

    /// Verifies detection of FPGA FASM bitstream files.
    #[test]
    fn test_detect_fpga_fasm() {
        let sample1 = "# Generated by Project X-Ray\nCLBLL_L_X12Y34.SLICEL_X0.ALUT.INIT[31:0] = 32'h00000000\nIOB_X0Y1.ENABLE 1\n";
        assert_eq!(detect_foreign_fasm(sample1), Some("an FPGA FASM"));

        let sample2 = "CLBLL_L_X12Y34.SLICEL_X0.ALUT.INIT[31:0] = 32'h00000000\n";
        assert_eq!(detect_foreign_fasm(sample2), Some("an FPGA FASM"));
    }

    /// Verifies that valid FrameAssembly programs are not misclassified as foreign `.fasm` files.
    #[test]
    fn test_valid_frameassembly_is_not_foreign() {
        let sample = "host client { ip 10.0.0.1 }\nflow myping(c, s) { c -> s icmp }\ncapture { myping(client, client) }\n";
        assert_eq!(detect_foreign_fasm(sample), None);
    }

    /// Verifies foreign `.fasm` remediation hints produced for lex errors.
    #[test]
    fn test_foreign_fasm_lex_error_help_hint() {
        let sample = "; x86 assembly file\nformat PE\n";
        let help = lex_error_help(sample, (0, 1));
        assert!(help.contains("x86 Flat Assembler"));
        assert!(help.contains(
            "FrameAssembly files declare host { ip ... }, flow(...), and capture { ... } blocks"
        ));
        assert!(help.contains("https://frameassembly-lang.dev/learn"));

        let fpga_sample = "# FPGA bitstream\nCLBLL_L_X0Y0.ENABLE 1\n";
        let fpga_help = lex_error_help(fpga_sample, (0, 1));
        assert!(fpga_help.contains("FPGA FASM"));
    }

    /// Verifies foreign `.fasm` remediation hints produced for parse errors.
    #[test]
    fn test_foreign_fasm_parse_error_help_hint() {
        let sample = "format PE GUI 4.0\nentry start\n";
        let help = parse_error_help("unexpected token", sample, (0, 6));
        assert!(help.contains("x86 Flat Assembler"));
        assert!(help.contains("https://frameassembly-lang.dev/learn"));
    }

    /// Verifies Quick Fix replacement hints for v4.0.0 migrations, `..=`, CIDR host bits,
    /// missing granularity, uppercase, and snake_case keyword typos.
    #[test]
    fn test_keyword_typo_parse_error_help() {
        let compile_src = "host a { ip 10.0.0.1 }\ncompile {}\n";
        assert!(
            parse_error_help("unexpected 'compile'", compile_src, (23, 7))
                .contains("replace 'compile' with 'capture'")
        );

        let repeat_src = "capture { repeat 2 {} }\n";
        assert!(
            parse_error_help("unexpected 'repeat'", repeat_src, (10, 6))
                .contains("replace 'repeat' with 'copies'")
        );

        let loop_src = "host a { ip 10.0.0.1 }\ncapture { loop 2 {} }\n";
        assert_eq!(
            parse_error_help("unexpected 'loop'", loop_src, (33, 4)),
            "Unknown keyword 'loop' (use 'iterations' to re-run lines, or 'copies' for exact byte copies): replace 'loop' with 'iterations'."
        );

        let swoop_src = "capture { swoop { a -> b icmp } }\n";
        assert!(parse_error_help("unexpected 'swoop'", swoop_src, (10, 5)).contains("a..b"));

        let rpl_src = "config { randompayloadlenght 32 }\ncapture {}\n";
        assert!(
            parse_error_help("unexpected 'randompayloadlenght'", rpl_src, (9, 19))
                .contains("random { payload")
        );

        assert!(
            parse_error_help("unexpected 'maxmtu'", "config { maxmtu 1500 }", (9, 6))
                .contains("replace 'maxmtu' with 'mtu'")
        );
        assert!(
            parse_error_help("unexpected 'perconnection'", "perconnection", (0, 13))
                .contains("replace 'perconnection' with 'session'")
        );
        assert!(
            parse_error_help("unexpected 'ping4'", "ping4", (0, 5))
                .contains("replace 'ping4' with 'ping'")
        );
        assert!(
            parse_error_help("unexpected 'use'", "use tcp", (0, 3)).contains("modules { ... }")
        );

        let cidr_msg = "non-zero host bits in CIDR: replace '10.20.0.5/24' with '10.20.0.0/24'";
        assert!(
            parse_error_help(cidr_msg, "config { random { ip 10.20.0.5/24 } }", (21, 12))
                .contains("replace '10.20.0.5/24' with '10.20.0.0/24'")
        );

        let gran_msg = "expected granularity 'host', 'session', or 'packet'";
        assert!(
            parse_error_help(gran_msg, "config { defaults { wait random } }", (25, 6))
                .contains("session")
        );

        assert_eq!(
            lex_error_help("1..=5", (1, 3)),
            "Range bounds are already inclusive with '..': replace '..=' with '..'."
        );

        let upper_src = "HOST a { ip 10.0.0.1 }\ncapture {}\n";
        let upper_help = parse_error_help("unexpected 'HOST'", upper_src, (0, 4));
        assert_eq!(
            upper_help,
            "Unknown keyword 'HOST': replace 'HOST' with 'host'."
        );

        let snake_src = "host a { ip 10.0.0.1 }\ncapture { a -> a icmp echo_request }\n";
        let snake_help = parse_error_help("unexpected 'echo_request'", snake_src, (45, 12));
        assert_eq!(
            snake_help,
            "Unknown keyword 'echo_request': replace 'echo_request' with 'echorequest'."
        );

        let lib_src = "flow helper(a, b) { a -> b icmp }\n";
        assert_eq!(detect_foreign_fasm(lib_src), None);
        let mod_err = CompilerError::module_error(
            "lab/hosts.frasm",
            "duplicate host",
            "host h { ip 10.0.0.1 }",
            (5, 1),
            Some("rename host".to_string()),
            Some(("main.frasm".to_string(), "config {}".to_string(), (0, 6))),
        );
        assert_eq!(mod_err.file(), Some("lab/hosts.frasm"));
        assert!(mod_err.source_code().is_some());
        assert!(mod_err.to_string().contains("imported from main.frasm"));
    }

    /// Verifies deduplication of repeated error prefixes and paste-recovery lex error hints.
    #[test]
    fn test_double_prefix_dedup_and_paste_recovery_lex_errors() {
        let err = CompilerError::ParseError {
            message: "syntax error: Syntax error: unexpected token 'foo'".to_string(),
            src: "foo".to_string(),
            span: (0, 3),
        };
        assert_eq!(err.to_string(), "syntax error: unexpected token 'foo'");
        assert!(err.code().is_none());

        let report = alloc::format!("{:?}", miette::Report::new(err));
        assert!(
            !report.contains("syntax error: Syntax error:"),
            "unexpected double prefix in report: {report}"
        );

        let nbsp = "host\u{00a0}a";
        assert!(lex_error_summary(nbsp, (4, 2)).contains("non-breaking space"));
        assert!(lex_error_help(nbsp, (4, 2)).contains("ASCII space"));

        let zwsp = "host\u{200b}a";
        assert!(lex_error_summary(zwsp, (4, 3)).contains("zero-width space"));
        assert!(lex_error_help(zwsp, (4, 3)).contains("U+200B"));

        let arrows = [
            ("a --> b", (2, 3), "replace '-->' with '->'"),
            ("a <-- b", (2, 3), "replace '<--' with '<-'"),
            ("a => b", (2, 2), "replace '=>' with '->'"),
            ("a \u{2192} b", (2, 3), "replace '\u{2192}' with '->'"),
            ("a \u{2190} b", (2, 3), "replace '\u{2190}' with '<-'"),
        ];
        for (src, span, needle) in arrows {
            assert!(lex_error_help(src, span).contains(needle));
            assert!(lex_error_summary(src, span).contains("arrow"));
        }
    }
}
