//! Multi-file `.frasm` linker and embedded standard library (`use` / `import`).
//!
//! Provides flat, canonical-path-deduplicated module loading for both native CLI filesystems
//! ([`load_native_project`], [`load_native_project_with_mode`]) and virtual in-memory / WebAssembly
//! workspaces ([`load_virtual_project`]), alongside the 10 zero-underscore embedded standard-library
//! modules (16 explicit flows) returned by [`stdlib_module_sources`].
//!
//! ## Import Rules Enforced
//! 1. Flat visibility: hosts and flows declared in transitive imports are visible everywhere.
//! 2. Cross-file duplicate host or flow names fail with [`CompilerError::ModuleError`] naming both files.
//! 3. Reserved stdlib flow names ([`crate::parser::RESERVED_STDLIB_FLOWS`]) cannot be redefined.
//! 4. Load-once deduplication by canonical real path (native) or normalized POSIX path (virtual).
//! 5. Import cycles are tolerated safely (loaded once, declarations only).
//! 6. Main-file hosts are numbered first (`host_order_index = Some(0..K)`), followed by imported hosts.
//! 7. Imported `compile {}` blocks and capture-wide settings (`randomseed`, `maxmtu`, `default*`,
//!    `random*`, `capturestart`) are ignored; file-local `use`, `import`, `typing static`, and
//!    `implicitsweep` apply.
//! 8. `mac <other_host>` alias targets and cycles are checked via DFS across all merged hosts.
//! 9. Diagnostics originating in imported files carry that file's [`miette::NamedSource`] plus
//!    `imported_from` pointing to the importing `import "<path>"` statement.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::ast::{ConfigBlock, FlowDef, HostDef, HostMacSpec, Program, StdModule};
use crate::error::CompilerError;
use crate::parser::{
    CompileLimits, is_reserved_stdlib_flow, parse_raw_module, validate_semantics_with_limits,
};

/// Maximum number of unique `.frasm` files loaded for a single project (guards against runaway graphs).
const MAX_LOADED_FILES: usize = 1_024;

/// Maximum nested `import` depth allowed while traversing a project graph.
const MAX_IMPORT_DEPTH: usize = 64;

/// Embedded `.frasm` source for `use tcp` (`tcphandshake`, `tcpsend`, `tcpclose`).
const STD_TCP_SOURCE: &str = include_str!("../stdlib/tcp.frasm");

/// Embedded `.frasm` source for `use sctp` (`sctphandshake`, `sctpclose`).
const STD_SCTP_SOURCE: &str = include_str!("../stdlib/sctp.frasm");

/// Embedded `.frasm` source for `use tls` (`tlshandshake`).
const STD_TLS_SOURCE: &str = include_str!("../stdlib/tls.frasm");

/// Embedded `.frasm` source for `use ssh` (`sshhandshake`).
const STD_SSH_SOURCE: &str = include_str!("../stdlib/ssh.frasm");

/// Embedded `.frasm` source for `use quic` (`quichandshake`).
const STD_QUIC_SOURCE: &str = include_str!("../stdlib/quic.frasm");

/// Embedded `.frasm` source for `use arp` (`arpresolve`).
const STD_ARP_SOURCE: &str = include_str!("../stdlib/arp.frasm");

/// Embedded `.frasm` source for `use ndp` (`ndpresolve`).
const STD_NDP_SOURCE: &str = include_str!("../stdlib/ndp.frasm");

/// Embedded `.frasm` source for `use icmp` (`ping4`, `ping6`).
const STD_ICMP_SOURCE: &str = include_str!("../stdlib/icmp.frasm");

/// Embedded `.frasm` source for `use dhcp` (`dhcpdora`, `dhcpsarr`).
const STD_DHCP_SOURCE: &str = include_str!("../stdlib/dhcp.frasm");

/// Embedded `.frasm` source for `use dns` (`dnslookup4`, `dnslookup6`).
const STD_DNS_SOURCE: &str = include_str!("../stdlib/dns.frasm");

/// Static single-module source table for `use tcp`.
const MOD_TCP: &[(&str, &str)] = &[("stdlib/tcp.frasm", STD_TCP_SOURCE)];
/// Static single-module source table for `use sctp`.
const MOD_SCTP: &[(&str, &str)] = &[("stdlib/sctp.frasm", STD_SCTP_SOURCE)];
/// Static single-module source table for `use tls`.
const MOD_TLS: &[(&str, &str)] = &[("stdlib/tls.frasm", STD_TLS_SOURCE)];
/// Static single-module source table for `use ssh`.
const MOD_SSH: &[(&str, &str)] = &[("stdlib/ssh.frasm", STD_SSH_SOURCE)];
/// Static single-module source table for `use quic`.
const MOD_QUIC: &[(&str, &str)] = &[("stdlib/quic.frasm", STD_QUIC_SOURCE)];
/// Static single-module source table for `use arp`.
const MOD_ARP: &[(&str, &str)] = &[("stdlib/arp.frasm", STD_ARP_SOURCE)];
/// Static single-module source table for `use ndp`.
const MOD_NDP: &[(&str, &str)] = &[("stdlib/ndp.frasm", STD_NDP_SOURCE)];
/// Static single-module source table for `use icmp`.
const MOD_ICMP: &[(&str, &str)] = &[("stdlib/icmp.frasm", STD_ICMP_SOURCE)];
/// Static single-module source table for `use dhcp`.
const MOD_DHCP: &[(&str, &str)] = &[("stdlib/dhcp.frasm", STD_DHCP_SOURCE)];
/// Static single-module source table for `use dns`.
const MOD_DNS: &[(&str, &str)] = &[("stdlib/dns.frasm", STD_DNS_SOURCE)];

/// Static deduplicated union of all 10 standard-library modules for `use std`.
const MOD_STD: &[(&str, &str)] = &[
    ("stdlib/arp.frasm", STD_ARP_SOURCE),
    ("stdlib/dhcp.frasm", STD_DHCP_SOURCE),
    ("stdlib/dns.frasm", STD_DNS_SOURCE),
    ("stdlib/icmp.frasm", STD_ICMP_SOURCE),
    ("stdlib/ndp.frasm", STD_NDP_SOURCE),
    ("stdlib/quic.frasm", STD_QUIC_SOURCE),
    ("stdlib/sctp.frasm", STD_SCTP_SOURCE),
    ("stdlib/ssh.frasm", STD_SSH_SOURCE),
    ("stdlib/tcp.frasm", STD_TCP_SOURCE),
    ("stdlib/tls.frasm", STD_TLS_SOURCE),
];

/// Returns embedded `(virtual_path, frasm_source)` pairs for the requested [`StdModule`].
///
/// `StdModule::Std` returns the deduplicated union of all 10 standard-library modules (16 flows).
#[must_use]
pub fn stdlib_module_sources(module: StdModule) -> &'static [(&'static str, &'static str)] {
    match module {
        StdModule::Tcp => MOD_TCP,
        StdModule::Sctp => MOD_SCTP,
        StdModule::Tls => MOD_TLS,
        StdModule::Ssh => MOD_SSH,
        StdModule::Quic => MOD_QUIC,
        StdModule::Arp => MOD_ARP,
        StdModule::Ndp => MOD_NDP,
        StdModule::Icmp => MOD_ICMP,
        StdModule::Dhcp => MOD_DHCP,
        StdModule::Dns => MOD_DNS,
        StdModule::Std => MOD_STD,
    }
}

/// Metadata tracking an importing `import "<path>"` site for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportSite {
    /// Importing file name or canonical path.
    importer_file: String,
    /// Full UTF-8 source buffer of the importing file.
    importer_src: String,
    /// Byte span `(start, len)` of the `import "<path>"` directive inside `importer_src`.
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
    /// First `import "<path>"` site that loaded this module (`None` for the entry file).
    imported_from: Option<ImportSite>,
}

/// Owns all loaded `.frasm` source buffers for a single- or multi-file project and produces a
/// merged, validated [`Program`] without self-referential `unsafe` code.
#[derive(Debug, Clone)]
pub struct LoadedProject {
    /// Entry file name or canonical path (always stored at index `0`).
    pub entry_file: String,
    /// Ordered loaded files with the entry file at index `0`, followed by DFS import order.
    files: Vec<LoadedFile>,
    /// Whether the entry file may omit `compile { ... }` (library validation mode).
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

    /// Parses, merges, and semantically validates all loaded files plus `use`d stdlib modules,
    /// returning a [`Program`] that borrows directly from `self` and static stdlib strings.
    ///
    /// # Errors
    /// Returns [`CompilerError`] (using [`CompilerError::ModuleError`] with owning source and
    /// `imported_from` context whenever an error belongs to an imported file).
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
            if !is_standalone_official_stdlib_entry(
                file_idx,
                self.allow_library_without_compile,
                loaded,
            ) {
                check_reserved_in_file(&parsed, file_idx, loaded)?;
            }
            check_typing_static_in_file(&parsed, file_idx, loaded)?;
            parsed_modules.push(parsed);
        }

        if parsed_modules[0].is_library && !self.allow_library_without_compile {
            let loaded = &self.files[0];
            return Err(CompilerError::ParseError {
                message: String::from(
                    "Entry .frasm file is missing 'compile { ... }' block (standalone library files omit compile { ... })",
                ),
                src: loaded.source.clone(),
                span: (0, loaded.source.len().min(1)),
            });
        }

        // Collect all `use`d stdlib module sources (idempotent deduplicated union).
        let mut stdlib_paths: BTreeMap<&'static str, &'static str> = BTreeMap::new();
        for parsed in &parsed_modules {
            for &(module, _) in &parsed.config.uses {
                for &(path, src) in stdlib_module_sources(module) {
                    stdlib_paths.insert(path, src);
                }
            }
        }

        // Fast path: single-file project with zero `use` directives preserves single-file validation.
        if parsed_modules.len() == 1 && stdlib_paths.is_empty() {
            let mut single = parsed_modules.remove(0);
            validate_semantics_with_limits(&mut single, entry_file.source.as_str(), self.limits)?;
            return Ok(single);
        }

        // Merge hosts (main file numbered first: 0..K, then imported files in DFS order: K..N).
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
                let mut cloned_flow = flow.clone();
                cloned_flow.implicit_sweep = parsed.config.implicit_sweep;
                merged_flows.push(cloned_flow);
            }
        }

        // Append deduplicated embedded stdlib flows.
        let mut seen_stdlib_flows: BTreeSet<String> = BTreeSet::new();
        for (std_path, std_src) in stdlib_paths {
            let std_prog = parse_raw_module(std_src).map_err(|err| {
                CompilerError::BackendError(format!(
                    "Internal error parsing embedded stdlib module '{std_path}': {err}"
                ))
            })?;
            for flow in std_prog.flows {
                if seen_stdlib_flows.insert(flow.name.to_ascii_lowercase()) {
                    merged_flows.push(flow);
                }
            }
        }

        // Entry file owns capture-wide `config` directives and the sole `compile { ... }` block.
        let entry_config: ConfigBlock<'_> = parsed_modules[0].config.clone();
        let entry_compile = parsed_modules[0].compile_block.clone();
        let entry_is_library = parsed_modules[0].is_library;

        let mut merged = Program {
            config: entry_config,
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

/// Converts a file-local [`CompilerError`] from an imported file into [`CompilerError::ModuleError`],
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
    MOD_STD.iter().any(|&(std_path, std_src)| {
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

/// Enforces file-local `typing static` on every `flow` declared within `loaded`.
fn check_typing_static_in_file(
    parsed: &Program<'_>,
    file_idx: usize,
    loaded: &LoadedFile,
) -> Result<(), CompilerError> {
    if !parsed.config.typing_static {
        return Ok(());
    }
    for flow in &parsed.flows {
        for param in &flow.typed_params {
            if param.ty.is_none() {
                let message = format!(
                    "Flow '{}' parameter '{}' requires an explicit type under 'typing static'",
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
                        "Declare host '{target}' in '{}' or an imported file.",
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

/// Resolves `import_path` relative to `importer_path` using normalized POSIX path rules.
fn resolve_virtual_import_path(importer_path: &str, import_path: &str) -> String {
    let norm_import = import_path.replace('\\', "/");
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
/// Relative `import "<path>"` directives are resolved against the importing file's normalized
/// POSIX parent directory and looked up in `virtual_files`. Duplicate diamond imports and import
/// cycles are safely loaded once.
///
/// # Errors
/// Returns [`CompilerError::ModuleError`] on missing imports, empty import paths, depth/count
/// overflows, or parse errors needed to discover transitive imports.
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

    /// Recursively visits a virtual module once, preserving DFS import order.
    fn visit_virtual(
        file_name: String,
        source: String,
        imported_from: Option<ImportSite>,
        depth: usize,
        lookup: &BTreeMap<String, &str>,
        files: &mut Vec<LoadedFile>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompilerError> {
        if depth > MAX_IMPORT_DEPTH {
            return Err(CompilerError::module_error(
                file_name.clone(),
                format!("Import depth exceeded maximum limit ({MAX_IMPORT_DEPTH})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if files.len() >= MAX_LOADED_FILES {
            return Err(CompilerError::module_error(
                file_name.clone(),
                format!("Project exceeded maximum imported file limit ({MAX_LOADED_FILES})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if !visited.insert(file_name.clone()) {
            return Ok(());
        }

        let imports: Vec<(String, (usize, usize))> = match parse_raw_module(source.as_str()) {
            Ok(parsed) => parsed.config.imports,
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

        for (import_path, import_span) in imports {
            if import_path.trim().is_empty() {
                return Err(CompilerError::module_error(
                    file_name,
                    String::from("Import path cannot be empty"),
                    source,
                    import_span,
                    Some(String::from(
                        "Provide a relative or absolute '.frasm' path.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            let target_key = resolve_virtual_import_path(&file_name, &import_path);
            if visited.contains(&target_key) {
                continue;
            }
            let Some(&target_src) = lookup.get(&target_key) else {
                return Err(CompilerError::module_error(
                    file_name.clone(),
                    format!("Imported module '{import_path}' was not found ('{target_key}')"),
                    source,
                    import_span,
                    Some(String::from(
                        "Ensure the imported '.frasm' file exists in the workspace or open tabs.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            };
            let site = ImportSite {
                importer_file: file_name.clone(),
                importer_src: source.clone(),
                span: import_span,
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

/// Loads a native filesystem `.frasm` entry project (requiring a `compile { ... }` block).
///
/// Relative `import "<path>"` directives resolve against the importing file's parent directory;
/// any readable relative or absolute path is permitted. Real paths are canonicalized via
/// `std::fs::canonicalize` so diamond imports and cycles load each file exactly once.
///
/// # Errors
/// Returns [`CompilerError`] if the entry file or any imported file cannot be read or canonicalized.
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
/// Returns [`CompilerError`] if the entry file or any imported file cannot be read or canonicalized.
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

    /// Recursively canonicalizes and reads each imported file once in DFS order.
    fn visit_native(
        canon_path: std::path::PathBuf,
        source: String,
        imported_from: Option<ImportSite>,
        depth: usize,
        files: &mut Vec<LoadedFile>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompilerError> {
        let file_name = canon_path.to_string_lossy().into_owned();
        if depth > MAX_IMPORT_DEPTH {
            return Err(CompilerError::module_error(
                file_name,
                format!("Import depth exceeded maximum limit ({MAX_IMPORT_DEPTH})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if files.len() >= MAX_LOADED_FILES {
            return Err(CompilerError::module_error(
                file_name,
                format!("Project exceeded maximum imported file limit ({MAX_LOADED_FILES})"),
                source,
                (0, 0),
                None,
                imported_from.as_ref().map(ImportSite::to_tuple),
            ));
        }
        if !visited.insert(file_name.clone()) {
            return Ok(());
        }

        let imports: Vec<(String, (usize, usize))> = match parse_raw_module(source.as_str()) {
            Ok(parsed) => parsed.config.imports,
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
        for (import_path, import_span) in imports {
            if import_path.trim().is_empty() {
                return Err(CompilerError::module_error(
                    file_name,
                    String::from("Import path cannot be empty"),
                    source,
                    import_span,
                    Some(String::from(
                        "Provide a relative or absolute '.frasm' path.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                ));
            }
            let raw_target = std::path::Path::new(&import_path);
            let joined = if raw_target.is_absolute() {
                raw_target.to_path_buf()
            } else {
                base_dir.join(raw_target)
            };
            let target_canon = std::fs::canonicalize(&joined).map_err(|err| {
                CompilerError::module_error(
                    file_name.clone(),
                    format!("Failed to import '{import_path}': {err}"),
                    source.clone(),
                    import_span,
                    Some(String::from(
                        "Check that the imported '.frasm' path is relative to the importing file and readable.",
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
                    format!("Failed to read imported file '{import_path}': {err}"),
                    source.clone(),
                    import_span,
                    Some(String::from(
                        "Ensure the imported '.frasm' file is valid UTF-8 and readable.",
                    )),
                    imported_from.as_ref().map(ImportSite::to_tuple),
                )
            })?;
            let site = ImportSite {
                importer_file: file_name.clone(),
                importer_src: source.clone(),
                span: import_span,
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

    #[test]
    fn test_stdlib_module_sources_counts_and_dedup() {
        assert_eq!(stdlib_module_sources(StdModule::Std).len(), 10);
        let mut flow_names = BTreeSet::new();
        for &(_path, src) in stdlib_module_sources(StdModule::Std) {
            let prog = parse_raw_module(src).expect("embedded stdlib module must parse");
            assert!(prog.hosts.is_empty(), "stdlib must declare zero hosts");
            assert!(prog.is_library, "stdlib must omit compile block");
            for flow in prog.flows {
                assert!(
                    flow_names.insert(flow.name.to_string()),
                    "duplicate stdlib flow '{}'",
                    flow.name
                );
            }
        }
        assert_eq!(flow_names.len(), 16);
    }

    #[test]
    fn test_virtual_project_diamond_cycle_and_host_order() {
        let mut vfiles = BTreeMap::new();
        vfiles.insert(
            String::from("lib/hosts.frasm"),
            String::from(
                r#"
                config { import "a.frasm" }
                host shared { ipv4 10.0.0.9 }
                "#,
            ),
        );
        vfiles.insert(
            String::from("lib/a.frasm"),
            String::from(
                r#"
                config { use tcp import "hosts.frasm" }
                host imported_a { ipv4 10.0.0.10 mac shared }
                "#,
            ),
        );
        let entry = r#"
            config { import "lib/hosts.frasm" import "lib/a.frasm" }
            host main_c { ipv4 10.0.0.1 }
            host main_s { ipv4 10.0.0.2 }
            compile { tcphandshake(main_c, main_s, 50000, 443) }
        "#;

        let proj = load_virtual_project("main.frasm", entry, &vfiles, false, CompileLimits::WASM)
            .expect("diamond + cycle must load once");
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
        })
        .expect("merged program must validate");
    }

    #[test]
    fn test_virtual_project_duplicate_host_and_mac_cycle_errors() {
        let mut dup_files = BTreeMap::new();
        dup_files.insert(
            String::from("lib/dup.frasm"),
            String::from("host h1 { ipv4 10.0.0.2 }"),
        );
        let dup_entry = r#"
            config { import "lib/dup.frasm" }
            host h1 { ipv4 10.0.0.1 }
            compile {}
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
            config { import "lib/b.frasm" }
            host a { ipv4 10.0.0.1 mac b }
            compile {}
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
    fn test_normalize_posix_path() {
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
    }
}
