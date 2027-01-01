//! Multi-file `.frasm` linker and automatic lazy standard-library prelude.
//!
//! Provides flat, canonical-path-deduplicated module loading for both native CLI filesystems
//! ([`load_native_project`], [`load_native_project_with_mode`]) and virtual in-memory / WebAssembly
//! workspaces ([`load_virtual_project`]), alongside the 10 embedded `stdlib/*.frasm` modules
//! (16 reserved flows described by [`PRELUDE_FLOW_METADATA`]).
//!
//! ## Linking Rules Enforced
//! 1. Automatic lazy prelude: only `stdlib/*.frasm` modules whose flows are transitively called
//!    by the user's program are parsed and merged (zero `use`/`std` keywords).
//! 2. Implicit `.frasm` extension: entries in `config { modules { ... } }` append `.frasm` when
//!    the exact path does not exist and does not already end in `.frasm` (case-insensitive).
//! 3. Flat visibility: hosts and flows declared in transitive modules are visible everywhere.
//! 4. Cross-file duplicate host or flow names fail with [`CompilerError::ModuleError`] naming both files.
//! 5. Reserved stdlib flow names ([`crate::parser::RESERVED_STDLIB_FLOWS`]) cannot be redefined.
//! 6. Load-once deduplication by canonical real path (native) or normalized POSIX path (virtual);
//!    module cycles are tolerated safely (loaded once, declarations only).
//! 7. Main-file hosts are numbered first (`host_order_index = Some(0..K)`), followed by linked
//!    module hosts in DFS order (`Some(K..N)`).
//! 8. Linked modules (`file_idx > 0`) MUST NOT contain a `capture { ... }` block.
//! 9. Field-by-field scalar `config {}` inheritance: entry-file settings always win; if two sibling
//!    modules set different values for the same setting and the entry file leaves it unset, linking
//!    fails with [`CompilerError::ModuleError`] naming both modules and the conflicting setting.
//!    `typing implicit | explicit` stays strictly file-local.
//! 10. `mac <other_host>` alias targets and cycles are checked via DFS across all merged hosts.
//! 11. Diagnostics originating in linked modules carry that file's [`miette::NamedSource`] plus
//!     `imported_from` pointing to the referencing `config { modules { ... } }` entry.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::ast::{
    CidrBlock, ConfigBlock, DefaultValueSpec, FlowDef, FlowStatement, HostDef, HostMacSpec,
    Program, RunStatement,
};
use crate::error::CompilerError;
use crate::lexer::Token;
use crate::parser::{
    CompileLimits, is_reserved_stdlib_flow, parse_raw_module, validate_semantics_with_limits,
};

/// Maximum number of unique `.frasm` files loaded for a single project (guards against runaway graphs).
const MAX_LOADED_FILES: usize = 1_024;

/// Maximum nested module-load depth allowed while traversing a project graph.
const MAX_MODULE_DEPTH: usize = 64;

/// Embedded `.frasm` source for `stdlib/arp.frasm` (`arpresolve`).
const STD_ARP_SOURCE: &str = include_str!("../stdlib/arp.frasm");
/// Embedded `.frasm` source for `stdlib/dhcp.frasm` (`dhcpdora`, `dhcpsarr`).
const STD_DHCP_SOURCE: &str = include_str!("../stdlib/dhcp.frasm");
/// Embedded `.frasm` source for `stdlib/dns.frasm` (`dnslookup4`, `dnslookup6`).
const STD_DNS_SOURCE: &str = include_str!("../stdlib/dns.frasm");
/// Embedded `.frasm` source for `stdlib/icmp.frasm` (`ping`).
const STD_ICMP_SOURCE: &str = include_str!("../stdlib/icmp.frasm");
/// Embedded `.frasm` source for `stdlib/ndp.frasm` (`ndpresolve`).
const STD_NDP_SOURCE: &str = include_str!("../stdlib/ndp.frasm");
/// Embedded `.frasm` source for `stdlib/quic.frasm` (`quichandshake`).
const STD_QUIC_SOURCE: &str = include_str!("../stdlib/quic.frasm");
/// Embedded `.frasm` source for `stdlib/sctp.frasm` (`sctphandshake`, `sctpclose`).
const STD_SCTP_SOURCE: &str = include_str!("../stdlib/sctp.frasm");
/// Embedded `.frasm` source for `stdlib/ssh.frasm` (`sshhandshake`).
const STD_SSH_SOURCE: &str = include_str!("../stdlib/ssh.frasm");
/// Embedded `.frasm` source for `stdlib/tcp.frasm` (`tcphandshake`, `tcpsend`, `tcpclose`, `tcpreset`).
const STD_TCP_SOURCE: &str = include_str!("../stdlib/tcp.frasm");
/// Embedded `.frasm` source for `stdlib/tls.frasm` (`tlshandshake`).
const STD_TLS_SOURCE: &str = include_str!("../stdlib/tls.frasm");

/// Table mapping `(module_name, virtual_path, embedded_source)` for all 10 `stdlib/*.frasm` files.
const STDLIB_MODULES: &[(&str, &str, &str)] = &[
    ("arp", "stdlib/arp.frasm", STD_ARP_SOURCE),
    ("dhcp", "stdlib/dhcp.frasm", STD_DHCP_SOURCE),
    ("dns", "stdlib/dns.frasm", STD_DNS_SOURCE),
    ("icmp", "stdlib/icmp.frasm", STD_ICMP_SOURCE),
    ("ndp", "stdlib/ndp.frasm", STD_NDP_SOURCE),
    ("quic", "stdlib/quic.frasm", STD_QUIC_SOURCE),
    ("sctp", "stdlib/sctp.frasm", STD_SCTP_SOURCE),
    ("ssh", "stdlib/ssh.frasm", STD_SSH_SOURCE),
    ("tcp", "stdlib/tcp.frasm", STD_TCP_SOURCE),
    ("tls", "stdlib/tls.frasm", STD_TLS_SOURCE),
];

/// Metadata describing one built-in flow in the automatic FrameAssembly standard-library prelude.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdlibFlowMeta {
    /// Reserved lowercase flow name (matches [`crate::parser::RESERVED_STDLIB_FLOWS`]).
    pub name: &'static str,
    /// Owning `stdlib/<module>.frasm` stem (e.g. `"tcp"`).
    pub module: &'static str,
    /// Canonical `.frasm` signature without the leading `flow ` keyword.
    pub signature: &'static str,
    /// Ordered `(parameter_name, datatype_name)` pairs for IDE Hover and dataset export.
    pub params: &'static [(&'static str, &'static str)],
    /// Number of wire frames emitted by a single invocation of this flow.
    pub emitted_packets: usize,
    /// Concise single-line networking summary of the flow.
    pub summary: &'static str,
}

/// Sorted metadata table covering all 16 reserved automatic-prelude flows across `stdlib/*.frasm`.
pub const PRELUDE_FLOW_METADATA: &[StdlibFlowMeta] = &[
    StdlibFlowMeta {
        name: "arpresolve",
        module: "arp",
        signature: "arpresolve(c, s)",
        params: &[("c", "ipv4"), ("s", "ipv4")],
        emitted_packets: 2,
        summary: "RFC 826 IPv4 ARP request and reply exchange between two IPv4 hosts.",
    },
    StdlibFlowMeta {
        name: "dhcpdora",
        module: "dhcp",
        signature: "dhcpdora(c, s, ipv4 offeredip, netmask mask)",
        params: &[
            ("c", "ipv4"),
            ("s", "ipv4"),
            ("offeredip", "ipv4"),
            ("mask", "netmask"),
        ],
        emitted_packets: 4,
        summary: "RFC 2131 DHCPv4 Discover/Offer/Request/Ack lease exchange with pre-lease broadcast.",
    },
    StdlibFlowMeta {
        name: "dhcpsarr",
        module: "dhcp",
        signature: "dhcpsarr(c, s, ipv6 offeredip)",
        params: &[("c", "ipv6"), ("s", "ipv6"), ("offeredip", "ipv6")],
        emitted_packets: 4,
        summary: "RFC 8415 DHCPv6 Solicit/Advertise/Request/Reply exchange to ff02::1:2.",
    },
    StdlibFlowMeta {
        name: "dnslookup4",
        module: "dns",
        signature: "dnslookup4(c, s, string name, ipv4 answer)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("name", "string"),
            ("answer", "ipv4"),
        ],
        emitted_packets: 2,
        summary: "RFC 1035 DNS A query and response pair with correlated txid 0x1234.",
    },
    StdlibFlowMeta {
        name: "dnslookup6",
        module: "dns",
        signature: "dnslookup6(c, s, string name, ipv6 answer)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("name", "string"),
            ("answer", "ipv6"),
        ],
        emitted_packets: 2,
        summary: "RFC 3596 DNS AAAA query and response pair with correlated txid 0x1234.",
    },
    StdlibFlowMeta {
        name: "ndpresolve",
        module: "ndp",
        signature: "ndpresolve(c, s)",
        params: &[("c", "ipv6"), ("s", "ipv6")],
        emitted_packets: 2,
        summary: "RFC 4861 IPv6 Neighbor Solicitation (solicited-node multicast) and Advertisement.",
    },
    StdlibFlowMeta {
        name: "ping",
        module: "icmp",
        signature: "ping(c, s)",
        params: &[("c", "host"), ("s", "host")],
        emitted_packets: 2,
        summary: "Dual-stack RFC 792 ICMPv4 / RFC 4443 ICMPv6 Echo Request and Echo Reply pair.",
    },
    StdlibFlowMeta {
        name: "quichandshake",
        module: "quic",
        signature: "quichandshake(c, s, port sport, port dport, string sni)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("sport", "port"),
            ("dport", "port"),
            ("sni", "string"),
        ],
        emitted_packets: 2,
        summary: "RFC 9000 QUIC v1 Initial ClientHello (with SNI) and ServerHello with swapped CIDs.",
    },
    StdlibFlowMeta {
        name: "sctpclose",
        module: "sctp",
        signature: "sctpclose(a, b, port sport, port dport)",
        params: &[
            ("a", "host"),
            ("b", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 3,
        summary: "RFC 9260 3-step graceful SCTP shutdown (SHUTDOWN, SHUTDOWN-ACK, SHUTDOWN-COMPLETE).",
    },
    StdlibFlowMeta {
        name: "sctphandshake",
        module: "sctp",
        signature: "sctphandshake(c, s, port sport, port dport)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 4,
        summary: "RFC 9260 4-way SCTP setup (INIT, INIT-ACK, COOKIE-ECHO, COOKIE-ACK) with vtag 0x12345678.",
    },
    StdlibFlowMeta {
        name: "sshhandshake",
        module: "ssh",
        signature: "sshhandshake(c, s, port sport, port dport)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 6,
        summary: "RFC 4253 SSH-2.0 banners, KEXINIT, and NEWKEYS exchange in both directions.",
    },
    StdlibFlowMeta {
        name: "tcpclose",
        module: "tcp",
        signature: "tcpclose(a, b, port sport, port dport)",
        params: &[
            ("a", "host"),
            ("b", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 3,
        summary: "RFC 9293 graceful TCP teardown (FIN-ACK, FIN-ACK, ACK) with explicit directions.",
    },
    StdlibFlowMeta {
        name: "tcphandshake",
        module: "tcp",
        signature: "tcphandshake(c, s, port sport, port dport)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 3,
        summary: "RFC 9293 3-way TCP handshake (SYN, SYN-ACK, ACK) on explicit (sport, dport).",
    },
    StdlibFlowMeta {
        name: "tcpreset",
        module: "tcp",
        signature: "tcpreset(a, b, port sport, port dport)",
        params: &[
            ("a", "host"),
            ("b", "host"),
            ("sport", "port"),
            ("dport", "port"),
        ],
        emitted_packets: 1,
        summary: "RFC 9293 abrupt TCP teardown sending a single RST-ACK from a:sport to b:dport.",
    },
    StdlibFlowMeta {
        name: "tcpsend",
        module: "tcp",
        signature: "tcpsend(a, b, port sport, port dport, string data)",
        params: &[
            ("a", "host"),
            ("b", "host"),
            ("sport", "port"),
            ("dport", "port"),
            ("data", "string"),
        ],
        emitted_packets: 2,
        summary: "RFC 9293 TCP PSH-ACK segment carrying string data followed by peer ACK.",
    },
    StdlibFlowMeta {
        name: "tlshandshake",
        module: "tls",
        signature: "tlshandshake(c, s, port sport, port dport, string sni)",
        params: &[
            ("c", "host"),
            ("s", "host"),
            ("sport", "port"),
            ("dport", "port"),
            ("sni", "string"),
        ],
        emitted_packets: 4,
        summary: "RFC 8446 TLS 1.3 ClientHello (with SNI), ServerHello, and two encrypted appdata records.",
    },
];

/// Looks up `(virtual_path, embedded_source)` for the `stdlib/*.frasm` module defining `flow_lower`.
fn stdlib_source_for_flow(flow_lower: &str) -> Option<(&'static str, &'static str)> {
    let idx = PRELUDE_FLOW_METADATA
        .binary_search_by_key(&flow_lower, |meta| meta.name)
        .ok()?;
    let module_name = PRELUDE_FLOW_METADATA[idx].module;
    STDLIB_MODULES
        .iter()
        .find(|&&(name, _, _)| name == module_name)
        .map(|&(_, path, src)| (path, src))
}

/// Metadata tracking a referencing `config { modules { ... } }` site for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportSite {
    /// Referencing file name or canonical path.
    importer_file: String,
    /// Full UTF-8 source buffer of the referencing file.
    importer_src: String,
    /// Byte span `(start, len)` of the module entry inside `importer_src`.
    span: (usize, usize),
}

impl ImportSite {
    /// Converts this site into the tuple layout expected by [`CompilerError::module_error`].
    fn to_tuple(&self) -> (String, String, (usize, usize)) {
        (
            self.importer_file.clone(),
            self.importer_src.clone(),
            self.span,
        )
    }
}

/// One owned `.frasm` file buffer stored inside [`LoadedProject`].
#[derive(Debug, Clone)]
struct LoadedFile {
    /// Canonical filesystem path (native) or normalized POSIX path (virtual).
    name: String,
    /// Full UTF-8 source text of this module.
    source: String,
    /// First `config { modules { ... } }` site that loaded this module (`None` for the entry file).
    imported_from: Option<ImportSite>,
}

/// Owns all loaded `.frasm` source buffers for a single- or multi-file project and produces a
/// merged, validated [`Program`] without self-referential `unsafe` code.
#[derive(Debug, Clone)]
pub struct LoadedProject {
    /// Entry file name or canonical path (always stored at index `0`).
    pub entry_file: String,
    /// Ordered loaded files with the entry file at index `0`, followed by DFS module order.
    files: Vec<LoadedFile>,
    /// Whether the entry file may omit `capture { ... }` (library validation mode).
    pub allow_library_without_compile: bool,
    /// Frame and wire-byte resource limits enforced during semantic validation.
    pub limits: CompileLimits,
}

impl LoadedProject {
    /// Returns the entry file's full UTF-8 source text.
    #[inline]
    #[must_use]
    pub fn entry_source(&self) -> &str {
        self.files.first().map_or("", |file| file.source.as_str())
    }

    /// Returns the total number of loaded user `.frasm` files (including the entry file).
    #[inline]
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Iterates over `(file_name, source_text)` for all loaded user files in deterministic order.
    pub fn files(&self) -> impl Iterator<Item = (&str, &str)> {
        self.files
            .iter()
            .map(|file| (file.name.as_str(), file.source.as_str()))
    }

    /// Parses, merges, and semantically validates all loaded files plus lazily linked prelude
    /// modules, returning a [`Program`] borrowing directly from `self` and static stdlib strings.
    ///
    /// # Errors
    /// Returns [`CompilerError`] (using [`CompilerError::ModuleError`] with owning source and
    /// `imported_from` context whenever an error belongs to a linked module, contains a forbidden
    /// `capture { ... }` block, or conflicts on an inherited scalar `config {}` setting).
    pub fn parse_and_merge(&self) -> Result<Program<'_>, CompilerError> {
        let Some(entry_file) = self.files.first() else {
            return Err(CompilerError::BackendError(String::from(
                "Cannot merge empty LoadedProject",
            )));
        };

        let mut parsed_modules: Vec<Program<'_>> = Vec::with_capacity(self.files.len());
        for (file_idx, loaded) in self.files.iter().enumerate() {
            let parsed = parse_raw_module(loaded.source.as_str())
                .map_err(|err| wrap_file_error(err, file_idx, loaded))?;
            if file_idx > 0 && !parsed.is_library {
                let capture_span = find_capture_keyword_span(loaded.source.as_str());
                return Err(CompilerError::module_error(
                    loaded.name.clone(),
                    format!(
                        "Linked module '{}' cannot contain a 'capture {{ ... }}' block",
                        loaded.name
                    ),
                    loaded.source.clone(),
                    capture_span,
                    Some(String::from(
                        "Move reusable packet sequences into a 'flow <name>(...) { ... }' block and call it from the entry file's 'capture { ... }'.",
                    )),
                    loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            if !is_standalone_official_stdlib_entry(
                file_idx,
                self.allow_library_without_compile,
                loaded,
            ) {
                check_reserved_in_file(&parsed, file_idx, loaded)?;
            }
            check_typing_explicit_in_file(&parsed, file_idx, loaded)?;
            parsed_modules.push(parsed);
        }

        if parsed_modules[0].is_library && !self.allow_library_without_compile {
            let loaded = &self.files[0];
            return Err(CompilerError::ParseError {
                message: String::from(
                    "Entry .frasm file is missing 'capture { ... }' block (standalone library files omit capture { ... })",
                ),
                src: loaded.source.clone(),
                span: (0, loaded.source.len().min(1)),
            });
        }

        // Collect user flow origins first so lazy prelude lookup never shadows/parses unnecessarily.
        let mut user_flow_names: BTreeSet<String> = BTreeSet::new();
        for parsed in &parsed_modules {
            for flow in &parsed.flows {
                user_flow_names.insert(flow.name.to_ascii_lowercase());
            }
        }

        // Lazily resolve only the `stdlib/*.frasm` modules transitively invoked by user code.
        let prelude_flows = collect_lazy_prelude_flows(&parsed_modules, &user_flow_names)?;

        // Fast path: single-file project invoking zero prelude flows preserves single-file validation.
        if parsed_modules.len() == 1 && prelude_flows.is_empty() {
            let mut single = parsed_modules.remove(0);
            validate_semantics_with_limits(&mut single, entry_file.source.as_str(), self.limits)?;
            return Ok(single);
        }

        // Merge hosts (main file numbered first: 0..K, then linked modules in DFS order: K..N).
        let mut host_origins: BTreeMap<String, (usize, (usize, usize))> = BTreeMap::new();
        let mut merged_hosts: Vec<HostDef<'_>> = Vec::new();
        let mut host_file_indices: Vec<usize> = Vec::new();

        for (file_idx, parsed) in parsed_modules.iter().enumerate() {
            let loaded = &self.files[file_idx];
            for host in &parsed.hosts {
                let key = host.name.to_ascii_lowercase();
                if let Some(&(prev_idx, _)) = host_origins.get(&key) {
                    let prev_name = &self.files[prev_idx].name;
                    return Err(CompilerError::module_error(
                        loaded.name.clone(),
                        format!(
                            "Duplicate host '{}' declared in '{}' conflicts with '{}'",
                            host.name, loaded.name, prev_name
                        ),
                        loaded.source.clone(),
                        host.span,
                        Some(format!(
                            "Rename host '{}' in '{}' or '{}' so every merged host name is unique.",
                            host.name, loaded.name, prev_name
                        )),
                        loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                    ));
                }
                host_origins.insert(key, (file_idx, host.span));
                let mut cloned = host.clone();
                cloned.host_order_index = Some(merged_hosts.len());
                merged_hosts.push(cloned);
                host_file_indices.push(file_idx);
            }
        }

        // Validate `mac <other_host>` aliases and cycles across all merged files with per-file spans.
        validate_merged_mac_aliases(&merged_hosts, &host_file_indices, &self.files)?;

        // Merge user flows checking cross-file duplicates and naming both conflicting files.
        let mut flow_origins: BTreeMap<String, (usize, (usize, usize))> = BTreeMap::new();
        let mut merged_flows: Vec<FlowDef<'_>> = Vec::new();
        for (file_idx, parsed) in parsed_modules.iter().enumerate() {
            let loaded = &self.files[file_idx];
            for flow in &parsed.flows {
                let key = flow.name.to_ascii_lowercase();
                if let Some(&(prev_idx, _)) = flow_origins.get(&key) {
                    let prev_name = &self.files[prev_idx].name;
                    return Err(CompilerError::module_error(
                        loaded.name.clone(),
                        format!(
                            "Duplicate flow '{}' declared in '{}' conflicts with '{}'",
                            flow.name, loaded.name, prev_name
                        ),
                        loaded.source.clone(),
                        flow.span,
                        Some(format!(
                            "Rename flow '{}' in '{}' or '{}' so every merged flow name is unique.",
                            flow.name, loaded.name, prev_name
                        )),
                        loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                    ));
                }
                flow_origins.insert(key, (file_idx, flow.span));
                merged_flows.push(flow.clone());
            }
        }

        // Append lazily loaded embedded stdlib flows.
        merged_flows.extend(prelude_flows);

        // Inherit scalar `config {}` settings field-by-field; entry file always wins,
        // and sibling module disagreements fail closed. `typing_explicit` stays file-local.
        let mut merged_config: ConfigBlock<'_> = parsed_modules[0].config.clone();
        merge_inherited_config(&mut merged_config, &parsed_modules, &self.files)?;

        let entry_compile = parsed_modules[0].compile_block.clone();
        let entry_is_library = parsed_modules[0].is_library;

        let mut merged = Program {
            config: merged_config,
            hosts: merged_hosts,
            flows: merged_flows,
            compile_block: entry_compile,
            is_library: entry_is_library,
            warnings: Vec::new(),
        };

        validate_semantics_with_limits(&mut merged, entry_file.source.as_str(), self.limits)?;
        Ok(merged)
    }

    /// Parses, merges, and validates this project, passing the borrowed [`Program`] to `f`.
    ///
    /// # Errors
    /// Propagates any [`CompilerError`] returned by [`Self::parse_and_merge`].
    pub fn with_program<R>(&self, f: impl FnOnce(&Program<'_>) -> R) -> Result<R, CompilerError> {
        let program = self.parse_and_merge()?;
        Ok(f(&program))
    }
}

/// Collects flow names invoked inside a slice of [`RunStatement`] nodes recursively.
fn collect_run_invocations(stmts: &[RunStatement<'_>], out: &mut Vec<String>) {
    for stmt in stmts {
        match stmt {
            RunStatement::Invocation(inv) => out.push(inv.name.to_ascii_lowercase()),
            RunStatement::Copies { body, .. } | RunStatement::Iterations { body, .. } => {
                collect_run_invocations(body, out);
            }
            RunStatement::Frame(_) | RunStatement::Wait { .. } => {}
        }
    }
}

/// Collects flow names invoked inside a slice of [`FlowStatement`] nodes recursively.
fn collect_flow_invocations(stmts: &[FlowStatement<'_>], out: &mut Vec<String>) {
    for stmt in stmts {
        match stmt {
            FlowStatement::Invocation(inv) => out.push(inv.name.to_ascii_lowercase()),
            FlowStatement::Copies { body, .. } | FlowStatement::Iterations { body, .. } => {
                collect_flow_invocations(body, out);
            }
            FlowStatement::Frame(_) | FlowStatement::Wait { .. } => {}
        }
    }
}

/// Lazily parses and returns only the embedded `stdlib/*.frasm` flows transitively invoked by
/// `parsed_modules` (entry `capture {}` block plus all declared user flows).
fn collect_lazy_prelude_flows<'a>(
    parsed_modules: &[Program<'a>],
    user_flow_names: &BTreeSet<String>,
) -> Result<Vec<FlowDef<'a>>, CompilerError> {
    let mut initial = Vec::new();
    if let Some(entry) = parsed_modules.first() {
        collect_run_invocations(&entry.compile_block, &mut initial);
    }
    for parsed in parsed_modules {
        for flow in &parsed.flows {
            collect_flow_invocations(&flow.body, &mut initial);
        }
    }

    let mut queue: VecDeque<String> = initial.into_iter().collect();
    let mut loaded_stdlib_paths: BTreeSet<&'static str> = BTreeSet::new();
    let mut seen_stdlib_flows: BTreeSet<String> = BTreeSet::new();
    let mut prelude_flows: Vec<FlowDef<'a>> = Vec::new();

    while let Some(flow_lower) = queue.pop_front() {
        if user_flow_names.contains(&flow_lower) {
            continue;
        }
        let Some((std_path, std_src)) = stdlib_source_for_flow(&flow_lower) else {
            continue;
        };
        if !loaded_stdlib_paths.insert(std_path) {
            continue;
        }
        let std_prog = parse_raw_module(std_src).map_err(|err| {
            CompilerError::BackendError(format!(
                "Internal error parsing embedded stdlib module '{std_path}': {err}"
            ))
        })?;
        let mut nested = Vec::new();
        for flow in std_prog.flows {
            if seen_stdlib_flows.insert(flow.name.to_ascii_lowercase()) {
                collect_flow_invocations(&flow.body, &mut nested);
                prelude_flows.push(flow);
            }
        }
        for name in nested {
            queue.push_back(name);
        }
    }

    Ok(prelude_flows)
}

/// Formats a [`CidrBlock`] for human-readable module conflict diagnostics.
fn format_cidr(cidr: CidrBlock) -> String {
    format!("{}/{}", cidr.addr, cidr.prefix_len)
}

/// Formats a `(min, max)` duration bound in nanoseconds for module conflict diagnostics.
fn format_wait_range(range: (u64, u64)) -> String {
    if range.0 == range.1 {
        format!("{}ns", range.0)
    } else {
        format!("{}ns..{}ns", range.0, range.1)
    }
}

/// Formats a `(min, max)` payload length bound in bytes for module conflict diagnostics.
fn format_payload_range(range: (usize, usize)) -> String {
    if range.0 == range.1 {
        format!("{}", range.0)
    } else {
        format!("{}..{}", range.0, range.1)
    }
}

/// Formats a [`DefaultValueSpec<T>`] for module conflict diagnostics.
fn format_default_spec<T: core::fmt::Display + Copy>(spec: DefaultValueSpec<T>) -> String {
    match spec {
        DefaultValueSpec::Fixed(val) => val.to_string(),
        DefaultValueSpec::Random(gran) => format!("random {}", gran.as_str()),
    }
}

/// Inherits one scalar `config {}` field from linked modules when the entry file leaves it unset,
/// failing with [`CompilerError::ModuleError`] if two sibling modules specify different values.
fn inherit_config_field<T: Copy + PartialEq>(
    setting: &str,
    entry_slot: &mut Option<T>,
    parsed_modules: &[Program<'_>],
    files: &[LoadedFile],
    getter: impl Fn(&ConfigBlock<'_>) -> Option<T>,
    formatter: impl Fn(T) -> String,
) -> Result<(), CompilerError> {
    if entry_slot.is_some() {
        return Ok(());
    }
    let mut chosen: Option<(usize, T)> = None;
    for (file_idx, parsed) in parsed_modules.iter().enumerate().skip(1) {
        let Some(val) = getter(&parsed.config) else {
            continue;
        };
        match chosen {
            None => chosen = Some((file_idx, val)),
            Some((prev_idx, prev_val)) if prev_val != val => {
                let prev_file = &files[prev_idx].name;
                let cur_loaded = &files[file_idx];
                return Err(CompilerError::module_error(
                    cur_loaded.name.clone(),
                    format!(
                        "Conflicting '{setting}' setting between '{}' ({}) and '{}' ({})",
                        prev_file,
                        formatter(prev_val),
                        cur_loaded.name,
                        formatter(val)
                    ),
                    cur_loaded.source.clone(),
                    parsed.config.span,
                    Some(format!(
                        "Set '{setting}' explicitly in the entry file '{}' to override linked modules, or align both modules.",
                        files[0].name
                    )),
                    cur_loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some((_, val)) = chosen {
        *entry_slot = Some(val);
    }
    Ok(())
}

/// Applies field-by-field scalar `config {}` inheritance across all 12 inheritable fields.
///
/// `typing_explicit` is intentionally excluded because it remains strictly file-local.
fn merge_inherited_config(
    merged: &mut ConfigBlock<'_>,
    parsed_modules: &[Program<'_>],
    files: &[LoadedFile],
) -> Result<(), CompilerError> {
    inherit_config_field(
        "config.mtu",
        &mut merged.mtu,
        parsed_modules,
        files,
        |c| c.mtu,
        |v| v.to_string(),
    )?;
    inherit_config_field(
        "config.capturestart",
        &mut merged.capture_start_sec,
        parsed_modules,
        files,
        |c| c.capture_start_sec,
        |v| v.to_string(),
    )?;
    inherit_config_field(
        "config.random.seed",
        &mut merged.random_seed,
        parsed_modules,
        files,
        |c| c.random_seed,
        |v| v.to_string(),
    )?;
    inherit_config_field(
        "config.random.ip (ipv4)",
        &mut merged.random_ipv4,
        parsed_modules,
        files,
        |c| c.random_ipv4,
        format_cidr,
    )?;
    inherit_config_field(
        "config.random.ip (ipv6)",
        &mut merged.random_ipv6,
        parsed_modules,
        files,
        |c| c.random_ipv6,
        format_cidr,
    )?;
    inherit_config_field(
        "config.random.wait",
        &mut merged.random_wait_ns,
        parsed_modules,
        files,
        |c| c.random_wait_ns,
        format_wait_range,
    )?;
    inherit_config_field(
        "config.random.payload",
        &mut merged.random_payload_bytes,
        parsed_modules,
        files,
        |c| c.random_payload_bytes,
        format_payload_range,
    )?;
    inherit_config_field(
        "config.defaults.wait",
        &mut merged.default_wait,
        parsed_modules,
        files,
        |c| c.default_wait,
        |v| match v {
            DefaultValueSpec::Fixed(ns) => format!("{ns}ns"),
            DefaultValueSpec::Random(gran) => format!("random {}", gran.as_str()),
        },
    )?;
    inherit_config_field(
        "config.defaults.ttl",
        &mut merged.default_ttl,
        parsed_modules,
        files,
        |c| c.default_ttl,
        format_default_spec,
    )?;
    inherit_config_field(
        "config.defaults.srcport",
        &mut merged.default_srcport,
        parsed_modules,
        files,
        |c| c.default_srcport,
        format_default_spec,
    )?;
    inherit_config_field(
        "config.defaults.win",
        &mut merged.default_window,
        parsed_modules,
        files,
        |c| c.default_window,
        format_default_spec,
    )?;
    inherit_config_field(
        "config.defaults.ipid",
        &mut merged.default_ipid,
        parsed_modules,
        files,
        |c| c.default_ipid,
        format_default_spec,
    )?;
    Ok(())
}

/// Finds the byte span `(start, len)` of the first `capture` keyword token in `src`.
fn find_capture_keyword_span(src: &str) -> (usize, usize) {
    if let Ok(tokens) = crate::lexer::lex_with_slices(src) {
        for (tok, span, _) in tokens {
            if tok == Token::Capture {
                return (span.start, span.end.saturating_sub(span.start));
            }
        }
    }
    (0, src.len().min(1))
}

/// Converts a file-local [`CompilerError`] from a linked module into [`CompilerError::ModuleError`],
/// leaving entry-file errors intact.
fn wrap_file_error(err: CompilerError, file_idx: usize, loaded: &LoadedFile) -> CompilerError {
    if file_idx == 0 {
        return err;
    }
    let imported_from = loaded.imported_from.as_ref().map(ImportSite::to_tuple);
    match err {
        CompilerError::LexError { src, span } => CompilerError::module_error(
            loaded.name.clone(),
            format!("Lexical error in '{}'", loaded.name),
            src,
            span,
            None,
            imported_from,
        ),
        CompilerError::ParseError { message, src, span }
        | CompilerError::SemanticError { message, src, span } => CompilerError::module_error(
            loaded.name.clone(),
            message,
            src,
            span,
            None,
            imported_from,
        ),
        other => other,
    }
}

/// Compares two string slices for equality while ignoring ASCII carriage-return (`\r`) bytes.
fn eq_ignoring_cr(left: &str, right: &str) -> bool {
    let mut left_bytes = left.bytes().filter(|&b| b != b'\r');
    let mut right_bytes = right.bytes().filter(|&b| b != b'\r');
    loop {
        match (left_bytes.next(), right_bytes.next()) {
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Returns `true` only when `loaded` is a standalone official `stdlib/<name>.frasm` library entry.
fn is_standalone_official_stdlib_entry(
    file_idx: usize,
    allow_library: bool,
    loaded: &LoadedFile,
) -> bool {
    if file_idx != 0 || !allow_library {
        return false;
    }
    let norm_name = loaded.name.replace('\\', "/");
    STDLIB_MODULES.iter().any(|&(_, std_path, std_src)| {
        norm_name == std_path
            || norm_name.ends_with(&format!("/{std_path}"))
            || eq_ignoring_cr(loaded.source.as_str(), std_src)
    })
}

/// Rejects user-defined flows whose names collide with globally reserved stdlib flow names.
fn check_reserved_in_file(
    parsed: &Program<'_>,
    file_idx: usize,
    loaded: &LoadedFile,
) -> Result<(), CompilerError> {
    for flow in &parsed.flows {
        if is_reserved_stdlib_flow(flow.name) {
            let message = format!(
                "Cannot redefine reserved standard-library flow '{}'",
                flow.name
            );
            if file_idx == 0 {
                return Err(CompilerError::SemanticError {
                    message,
                    src: loaded.source.clone(),
                    span: flow.span,
                });
            }
            return Err(CompilerError::module_error(
                loaded.name.clone(),
                message,
                loaded.source.clone(),
                flow.span,
                Some(format!(
                    "Choose a different name than reserved stdlib flow '{}'.",
                    flow.name
                )),
                loaded.imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
    }
    Ok(())
}

/// Enforces file-local `typing explicit` on every `flow` declared within `loaded`.
fn check_typing_explicit_in_file(
    parsed: &Program<'_>,
    file_idx: usize,
    loaded: &LoadedFile,
) -> Result<(), CompilerError> {
    if parsed.config.typing_explicit != Some(true) {
        return Ok(());
    }
    for flow in &parsed.flows {
        for param in &flow.typed_params {
            if param.ty.is_none() {
                let message = format!(
                    "Flow '{}' parameter '{}' requires an explicit type under 'typing explicit'",
                    flow.name, param.name
                );
                if file_idx == 0 {
                    return Err(CompilerError::SemanticError {
                        message,
                        src: loaded.source.clone(),
                        span: param.span,
                    });
                }
                return Err(CompilerError::module_error(
                    loaded.name.clone(),
                    message,
                    loaded.source.clone(),
                    param.span,
                    Some(format!(
                        "Add an explicit type prefix to parameter '{}' in '{}'.",
                        param.name, loaded.name
                    )),
                    loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
        }
    }
    Ok(())
}

/// Validates every `mac <other_host>` alias target and detects self/mutual cycles via DFS across
/// all merged hosts while attributing diagnostics to the exact owning file.
fn validate_merged_mac_aliases(
    hosts: &[HostDef<'_>],
    host_file_indices: &[usize],
    files: &[LoadedFile],
) -> Result<(), CompilerError> {
    let mut index_by_name: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, host) in hosts.iter().enumerate() {
        index_by_name.insert(host.name.to_ascii_lowercase(), idx);
    }

    // State: 0 = unvisited, 1 = on active DFS stack, 2 = verified acyclic.
    let mut state = vec![0u8; hosts.len()];
    for start in 0..hosts.len() {
        if state[start] != 0 {
            continue;
        }
        let mut chain: Vec<usize> = Vec::new();
        let mut cursor = start;
        loop {
            state[cursor] = 1;
            chain.push(cursor);
            let Some(HostMacSpec::Alias(target, alias_span)) = hosts[cursor].mac_spec else {
                break;
            };
            let target_key = target.to_ascii_lowercase();
            let Some(&next) = index_by_name.get(&target_key) else {
                let file_idx = host_file_indices[cursor];
                let loaded = &files[file_idx];
                let message = format!(
                    "Host '{}' references undefined host '{}' in 'mac'",
                    hosts[cursor].name, target
                );
                if file_idx == 0 {
                    return Err(CompilerError::SemanticError {
                        message,
                        src: loaded.source.clone(),
                        span: alias_span,
                    });
                }
                return Err(CompilerError::module_error(
                    loaded.name.clone(),
                    message,
                    loaded.source.clone(),
                    alias_span,
                    Some(format!(
                        "Declare host '{target}' in '{}' or a linked module.",
                        loaded.name
                    )),
                    loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            };
            if state[next] == 1 {
                let cycle_start = chain.iter().position(|&idx| idx == next).unwrap_or(0);
                let mut names: Vec<&str> = chain[cycle_start..]
                    .iter()
                    .map(|&idx| hosts[idx].name)
                    .collect();
                names.push(hosts[next].name);
                let cycle_desc = names.join(" -> ");
                let file_idx = host_file_indices[cursor];
                let loaded = &files[file_idx];
                let message = format!("Cyclic host 'mac' alias detected: {cycle_desc}");
                if file_idx == 0 {
                    return Err(CompilerError::SemanticError {
                        message,
                        src: loaded.source.clone(),
                        span: alias_span,
                    });
                }
                return Err(CompilerError::module_error(
                    loaded.name.clone(),
                    message,
                    loaded.source.clone(),
                    alias_span,
                    Some(String::from(
                        "Break the cycle by assigning a literal or 'random' MAC to at least one host.",
                    )),
                    loaded.imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            if state[next] == 2 {
                break;
            }
            cursor = next;
        }
        for idx in chain {
            state[idx] = 2;
        }
    }
    Ok(())
}

/// Returns `true` when the final path component ends with `.frasm` (ASCII case-insensitive,
/// byte-indexed to remain safe on arbitrary UTF-8 names and dotted stems like `lab.v2`).
fn has_frasm_ext(raw: &str) -> bool {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let tail = base.as_bytes();
    tail.len() >= 6 && tail[tail.len() - 6..].eq_ignore_ascii_case(b".frasm")
}

/// Normalizes a POSIX-style path (converting `\` to `/` and collapsing `.` and `..` segments).
fn normalize_posix_path(raw: &str) -> String {
    let slash_norm = raw.replace('\\', "/");
    let is_abs = slash_norm.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in slash_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|&prev| prev != "..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        String::from(".")
    } else {
        parts.join("/")
    }
}

/// Resolves `module_path` relative to `importer_path` using normalized POSIX path rules.
fn resolve_virtual_import_path(importer_path: &str, module_path: &str) -> String {
    let norm_import = module_path.replace('\\', "/");
    if norm_import.starts_with('/') {
        return normalize_posix_path(&norm_import);
    }
    let norm_importer = normalize_posix_path(importer_path);
    match norm_importer.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => {
            normalize_posix_path(&format!("{parent}/{norm_import}"))
        }
        Some(_) => normalize_posix_path(&format!("/{norm_import}")),
        None => normalize_posix_path(&norm_import),
    }
}

/// Loads a virtual in-memory / WebAssembly project graph without touching `std::fs`.
///
/// Relative `config { modules { ... } }` entries resolve against the referencing file's normalized
/// POSIX parent directory and append `.frasm` implicitly when the exact key is absent and does not
/// already end in `.frasm`. Duplicate diamond links and cycles are safely loaded once.
///
/// # Errors
/// Returns [`CompilerError::ModuleError`] on missing modules, empty module paths, or depth/count
/// overflows.
pub fn load_virtual_project(
    entry_name: &str,
    entry_src: &str,
    virtual_files: &BTreeMap<String, String>,
    allow_library_without_compile: bool,
    limits: CompileLimits,
) -> Result<LoadedProject, CompilerError> {
    let mut normalized_lookup: BTreeMap<String, &str> = BTreeMap::new();
    for (key, val) in virtual_files {
        normalized_lookup.insert(normalize_posix_path(key), val.as_str());
    }

    let entry_norm = normalize_posix_path(entry_name);
    let mut files: Vec<LoadedFile> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();

    /// Recursively visits a virtual module once, preserving DFS link order.
    fn visit_virtual(
        file_name: String,
        source: String,
        imported_from: Option<ImportSite>,
        depth: usize,
        lookup: &BTreeMap<String, &str>,
        files: &mut Vec<LoadedFile>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompilerError> {
        if depth > MAX_MODULE_DEPTH {
            return Err(CompilerError::module_error(
                file_name.clone(),
                format!("Module nesting depth exceeded maximum limit ({MAX_MODULE_DEPTH})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if files.len() >= MAX_LOADED_FILES {
            return Err(CompilerError::module_error(
                file_name.clone(),
                format!("Project exceeded maximum linked module limit ({MAX_LOADED_FILES})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if !visited.insert(file_name.clone()) {
            return Ok(());
        }

        let modules: Vec<(String, (usize, usize))> = match parse_raw_module(source.as_str()) {
            Ok(parsed) => parsed.config.modules,
            Err(_) => {
                // Keep broken file in `files` so `parse_and_merge` reports exact file/span diagnostics.
                files.push(LoadedFile {
                    name: file_name,
                    source,
                    imported_from,
                });
                return Ok(());
            }
        };

        files.push(LoadedFile {
            name: file_name.clone(),
            source: source.clone(),
            imported_from: imported_from.clone(),
        });

        for (module_path, module_span) in modules {
            if module_path.trim().is_empty() {
                return Err(CompilerError::module_error(
                    file_name,
                    String::from("Module path cannot be empty"),
                    source,
                    module_span,
                    Some(String::from(
                        "Provide a module name or relative '.frasm' path inside 'config { modules { ... } }'.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            let exact_key = resolve_virtual_import_path(&file_name, &module_path);
            let (target_key, target_src_opt) = if let Some(&src) = lookup.get(&exact_key) {
                (exact_key, Some(src))
            } else if !has_frasm_ext(&exact_key) {
                let with_ext = format!("{exact_key}.frasm");
                if let Some(&src) = lookup.get(&with_ext) {
                    (with_ext, Some(src))
                } else {
                    (exact_key, None)
                }
            } else {
                (exact_key, None)
            };
            if visited.contains(&target_key) {
                continue;
            }
            let Some(target_src) = target_src_opt else {
                return Err(CompilerError::module_error(
                    file_name.clone(),
                    format!("Linked module '{module_path}' was not found ('{target_key}')"),
                    source,
                    module_span,
                    Some(String::from(
                        "Ensure the '.frasm' module exists in the workspace or open tabs.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            };
            let site = ImportSite {
                importer_file: file_name.clone(),
                importer_src: source.clone(),
                span: module_span,
            };
            visit_virtual(
                target_key,
                target_src.to_string(),
                Some(site),
                depth + 1,
                lookup,
                files,
                visited,
            )?;
        }
        Ok(())
    }

    visit_virtual(
        entry_norm.clone(),
        entry_src.to_string(),
        None,
        0,
        &normalized_lookup,
        &mut files,
        &mut visited,
    )?;

    Ok(LoadedProject {
        entry_file: entry_norm,
        files,
        allow_library_without_compile,
        limits,
    })
}

/// Canonicalizes a native module path, falling back to `<path>.frasm` when the exact path is
/// absent (or a directory) and does not already end in `.frasm` (preserving dotted stems).
#[cfg(not(target_arch = "wasm32"))]
fn canonicalize_module_path(
    joined: &std::path::Path,
    raw_module_path: &str,
) -> std::io::Result<std::path::PathBuf> {
    let first = std::fs::canonicalize(joined);
    if let Ok(ref canon) = first
        && std::fs::metadata(canon).is_ok_and(|meta| meta.is_file())
    {
        return first;
    }
    if !has_frasm_ext(raw_module_path) {
        let mut with_ext = joined.as_os_str().to_os_string();
        with_ext.push(".frasm");
        let ext_res = std::fs::canonicalize(std::path::Path::new(&with_ext));
        if ext_res.is_ok() {
            return ext_res;
        }
        if first.is_ok() {
            return first;
        }
        return ext_res;
    }
    first
}

/// Loads a native filesystem `.frasm` entry project (requiring a `capture { ... }` block).
///
/// Relative `config { modules { ... } }` entries resolve against the referencing file's parent
/// directory and append `.frasm` implicitly when absent. Real paths are canonicalized via
/// `std::fs::canonicalize` so diamond links and cycles load each file exactly once.
///
/// # Errors
/// Returns [`CompilerError`] if the entry file or any linked module cannot be read or canonicalized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_native_project(
    entry_path: &std::path::Path,
    limits: CompileLimits,
) -> Result<LoadedProject, CompilerError> {
    load_native_project_with_mode(entry_path, false, limits)
}

/// Loads a native filesystem `.frasm` project with explicit library-file allowance.
///
/// Pass `allow_library_without_compile = true` for `frameassembly show lib.frasm` validation.
///
/// # Errors
/// Returns [`CompilerError`] if the entry file or any linked module cannot be read or canonicalized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_native_project_with_mode(
    entry_path: &std::path::Path,
    allow_library_without_compile: bool,
    limits: CompileLimits,
) -> Result<LoadedProject, CompilerError> {
    let entry_canon = std::fs::canonicalize(entry_path).map_err(|err| {
        CompilerError::BackendError(format!("Failed to read '{}': {err}", entry_path.display()))
    })?;
    let entry_src = std::fs::read_to_string(&entry_canon).map_err(|err| {
        CompilerError::BackendError(format!("Failed to read '{}': {err}", entry_path.display()))
    })?;
    let entry_name = entry_canon.to_string_lossy().into_owned();

    let mut files: Vec<LoadedFile> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();

    /// Recursively canonicalizes and reads each linked module once in DFS order.
    fn visit_native(
        canon_path: std::path::PathBuf,
        source: String,
        imported_from: Option<ImportSite>,
        depth: usize,
        files: &mut Vec<LoadedFile>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompilerError> {
        let file_name = canon_path.to_string_lossy().into_owned();
        if depth > MAX_MODULE_DEPTH {
            return Err(CompilerError::module_error(
                file_name,
                format!("Module nesting depth exceeded maximum limit ({MAX_MODULE_DEPTH})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if files.len() >= MAX_LOADED_FILES {
            return Err(CompilerError::module_error(
                file_name,
                format!("Project exceeded maximum linked module limit ({MAX_LOADED_FILES})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if !visited.insert(file_name.clone()) {
            return Ok(());
        }

        let modules: Vec<(String, (usize, usize))> = match parse_raw_module(source.as_str()) {
            Ok(parsed) => parsed.config.modules,
            Err(_) => {
                files.push(LoadedFile {
                    name: file_name,
                    source,
                    imported_from,
                });
                return Ok(());
            }
        };

        files.push(LoadedFile {
            name: file_name.clone(),
            source: source.clone(),
            imported_from: imported_from.clone(),
        });

        let base_dir = canon_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        for (module_path, module_span) in modules {
            if module_path.trim().is_empty() {
                return Err(CompilerError::module_error(
                    file_name,
                    String::from("Module path cannot be empty"),
                    source,
                    module_span,
                    Some(String::from(
                        "Provide a module name or relative '.frasm' path inside 'config { modules { ... } }'.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            let raw_target = std::path::Path::new(&module_path);
            let joined = if raw_target.is_absolute() {
                raw_target.to_path_buf()
            } else {
                base_dir.join(raw_target)
            };
            let target_canon =
                canonicalize_module_path(&joined, &module_path).map_err(|err| {
                    CompilerError::module_error(
                        file_name.clone(),
                        format!("Failed to load module '{module_path}': {err}"),
                        source.clone(),
                        module_span,
                        Some(String::from(
                            "Check that the '.frasm' module path is relative to the referencing file and readable.",
                        )),
                        imported_from.as_ref().map(ImportSite::to_tuple),
                    )
                })?;
            let target_key = target_canon.to_string_lossy().into_owned();
            if visited.contains(&target_key) {
                continue;
            }
            let target_src = std::fs::read_to_string(&target_canon).map_err(|err| {
                CompilerError::module_error(
                    file_name.clone(),
                    format!("Failed to read module '{module_path}': {err}"),
                    source.clone(),
                    module_span,
                    Some(String::from(
                        "Ensure the '.frasm' module is valid UTF-8 and readable.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                )
            })?;
            let site = ImportSite {
                importer_file: file_name.clone(),
                importer_src: source.clone(),
                span: module_span,
            };
            visit_native(
                target_canon,
                target_src,
                Some(site),
                depth + 1,
                files,
                visited,
            )?;
        }
        Ok(())
    }

    visit_native(entry_canon, entry_src, None, 0, &mut files, &mut visited)?;

    Ok(LoadedProject {
        entry_file: entry_name,
        files,
        allow_library_without_compile,
        limits,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Extracts the `// Example:` `.frasm` snippet from a `stdlib/*.frasm` doc header.
    fn extract_example_block(src: &str) -> String {
        let mut in_example = false;
        let mut lines = Vec::new();
        for line in src.lines() {
            if line.trim() == "// Example:" {
                in_example = true;
                continue;
            }
            if in_example {
                if let Some(rest) = line.strip_prefix("//   ") {
                    lines.push(rest);
                } else {
                    break;
                }
            }
        }
        lines.join("\n")
    }

    #[test]
    fn test_prelude_metadata_matches_stdlib_files_and_examples() {
        assert_eq!(STDLIB_MODULES.len(), 10);
        assert_eq!(PRELUDE_FLOW_METADATA.len(), 16);
        assert_eq!(
            PRELUDE_FLOW_METADATA.len(),
            crate::parser::RESERVED_STDLIB_FLOWS.len()
        );

        let mut meta_names: Vec<&str> = Vec::with_capacity(PRELUDE_FLOW_METADATA.len());
        let mut parsed_flow_names = BTreeSet::new();
        let meta_by_name: BTreeMap<&str, &StdlibFlowMeta> = PRELUDE_FLOW_METADATA
            .iter()
            .map(|m| {
                meta_names.push(m.name);
                (m.name, m)
            })
            .collect();
        assert_eq!(meta_names.as_slice(), crate::parser::RESERVED_STDLIB_FLOWS);

        for &(mod_name, path, src) in STDLIB_MODULES {
            assert!(!src.contains('\r'), "CR byte found in {path}");
            assert!(!src.contains("use "), "stale 'use' found in {path}");
            assert!(
                !src.contains("compile {"),
                "stale 'compile {{' found in {path}"
            );
            let prog = parse_raw_module(src).expect("embedded stdlib module must parse");
            assert!(prog.hosts.is_empty(), "{path} must declare zero hosts");
            assert!(prog.is_library, "{path} must omit capture block");
            for flow in prog.flows {
                let meta = meta_by_name
                    .get(flow.name)
                    .expect("stdlib flow must exist in PRELUDE_FLOW_METADATA");
                assert_eq!(meta.module, mod_name);
                assert_eq!(meta.emitted_packets, flow.body.len());
                assert!(
                    src.contains(&format!("flow {} {{", meta.signature)),
                    "{path} missing signature '{}'",
                    meta.signature
                );
                assert!(
                    parsed_flow_names.insert(flow.name.to_string()),
                    "duplicate stdlib flow '{}'",
                    flow.name
                );
            }

            let example = extract_example_block(src);
            assert!(!example.is_empty(), "{path} missing Example block");
            let proj = load_virtual_project(
                "example.frasm",
                &example,
                &BTreeMap::new(),
                false,
                CompileLimits::WASM,
            )
            .expect("stdlib example must load");
            proj.parse_and_merge()
                .expect("stdlib example must parse and validate cleanly");
        }
        assert_eq!(parsed_flow_names.len(), 16);
    }

    #[test]
    fn test_virtual_project_lazy_prelude_diamond_cycle_and_implicit_ext() {
        let mut vfiles = BTreeMap::new();
        vfiles.insert(
            String::from("lib/hosts.frasm"),
            String::from(
                r#"
                config { modules { a } }
                host shared { ipv4 10.0.0.9 }
                "#,
            ),
        );
        vfiles.insert(
            String::from("lib/a.frasm"),
            String::from(
                r#"
                config { modules { "hosts.frasm" } }
                host imported_a { ipv4 10.0.0.10 mac shared }
                "#,
            ),
        );
        let entry = r#"
            config { modules { "lib/hosts" "lib/a" } }
            host main_c { ipv4 10.0.0.1 }
            host main_s { ipv4 10.0.0.2 }
            capture {
                tcphandshake(main_c, main_s, 50000, 443)
                tcpreset(main_c, main_s, 50000, 443)
            }
        "#;

        let proj = load_virtual_project("main.frasm", entry, &vfiles, false, CompileLimits::WASM)
            .expect("diamond + cycle + implicit .frasm must load once");
        assert_eq!(proj.file_count(), 3);
        proj.with_program(|prog| {
            assert_eq!(prog.hosts[0].name, "main_c");
            assert_eq!(prog.hosts[0].host_order_index, Some(0));
            assert_eq!(prog.hosts[1].name, "main_s");
            assert_eq!(prog.hosts[1].host_order_index, Some(1));
            assert_eq!(prog.hosts[2].name, "shared");
            assert_eq!(prog.hosts[2].host_order_index, Some(2));
            assert_eq!(prog.hosts[3].name, "imported_a");
            assert_eq!(prog.hosts[3].host_order_index, Some(3));
            // Only `tcp.frasm` (4 flows) should be linked lazily.
            assert_eq!(prog.flows.len(), 4);
            assert!(prog.flows.iter().any(|f| f.name == "tcpreset"));
        })
        .expect("merged program must validate");
    }

    #[test]
    fn test_virtual_project_rejects_capture_in_module() {
        let mut vfiles = BTreeMap::new();
        vfiles.insert(
            String::from("bad.frasm"),
            String::from("host h2 { ipv4 10.0.0.2 }\ncapture {}"),
        );
        let entry = r#"
            config { modules { bad } }
            host h1 { ipv4 10.0.0.1 }
            capture {}
        "#;
        let proj =
            load_virtual_project("main.frasm", entry, &vfiles, false, CompileLimits::WASM).unwrap();
        let err = proj.parse_and_merge().unwrap_err();
        assert!(matches!(err, CompilerError::ModuleError { .. }));
        assert!(err.to_string().contains("capture"));
    }

    #[test]
    fn test_virtual_project_config_inheritance_and_conflict() {
        let mut vfiles = BTreeMap::new();
        vfiles.insert(
            String::from("m1.frasm"),
            String::from("config { mtu 1400 typing explicit }\nflow f1(host a) {}"),
        );
        vfiles.insert(
            String::from("m2.frasm"),
            String::from("config { mtu 1500 }\nflow f2(a) {}"),
        );

        let entry_conflict = r#"
            config { modules { m1 m2 } }
            host h1 { ipv4 10.0.0.1 }
            capture {}
        "#;
        let conflict_proj = load_virtual_project(
            "main.frasm",
            entry_conflict,
            &vfiles,
            false,
            CompileLimits::WASM,
        )
        .unwrap();
        let err = conflict_proj.parse_and_merge().unwrap_err();
        assert!(matches!(err, CompilerError::ModuleError { .. }));
        let msg = err.to_string();
        assert!(msg.contains("config.mtu"));
        assert!(msg.contains("m1.frasm"));
        assert!(msg.contains("m2.frasm"));

        let entry_override = r#"
            config {
                mtu 1280
                modules { m1 m2 }
            }
            host h1 { ipv4 10.0.0.1 }
            flow untyped_ok(a) {}
            capture {}
        "#;
        let ok_proj = load_virtual_project(
            "main.frasm",
            entry_override,
            &vfiles,
            false,
            CompileLimits::WASM,
        )
        .unwrap();
        ok_proj
            .with_program(|prog| {
                assert_eq!(prog.config.mtu, Some(1280));
                assert_eq!(prog.config.typing_explicit, None);
            })
            .expect("entry override must resolve sibling conflict and keep typing local");
    }

    #[test]
    fn test_virtual_project_duplicate_host_and_mac_cycle_errors() {
        let mut dup_files = BTreeMap::new();
        dup_files.insert(
            String::from("lib/dup.frasm"),
            String::from("host h1 { ipv4 10.0.0.2 }"),
        );
        let dup_entry = r#"
            config { modules { "lib/dup" } }
            host h1 { ipv4 10.0.0.1 }
            capture {}
        "#;
        let dup_proj = load_virtual_project(
            "main.frasm",
            dup_entry,
            &dup_files,
            false,
            CompileLimits::WASM,
        )
        .unwrap();
        let err = dup_proj.parse_and_merge().unwrap_err();
        assert!(matches!(err, CompilerError::ModuleError { .. }));

        let mut cyc_files = BTreeMap::new();
        cyc_files.insert(
            String::from("lib/b.frasm"),
            String::from("host b { ipv4 10.0.0.2 mac a }"),
        );
        let cyc_entry = r#"
            config { modules { "lib/b" } }
            host a { ipv4 10.0.0.1 mac b }
            capture {}
        "#;
        let cyc_proj = load_virtual_project(
            "main.frasm",
            cyc_entry,
            &cyc_files,
            false,
            CompileLimits::WASM,
        )
        .unwrap();
        let cyc_err = cyc_proj.parse_and_merge().unwrap_err();
        assert!(cyc_err.to_string().contains("Cyclic host 'mac' alias"));
    }

    #[test]
    fn test_normalize_posix_path_and_implicit_ext() {
        assert_eq!(
            resolve_virtual_import_path("lab/sub/entry.frasm", "../hosts.frasm"),
            "lab/hosts.frasm"
        );
        assert_eq!(
            resolve_virtual_import_path("main.frasm", "./lib\\common.frasm"),
            "lib/common.frasm"
        );
        assert_eq!(
            resolve_virtual_import_path("lab/entry.frasm", "/abs/shared.frasm"),
            "/abs/shared.frasm"
        );
        assert!(has_frasm_ext("hosts.frasm"));
        assert!(has_frasm_ext("dir/HOSTS.FRASM"));
        assert!(!has_frasm_ext("lab.v2"));
        assert!(!has_frasm_ext("café"));
    }
}
