//! Classic libpcap (`.pcap`) and PCAP Next Generation (`PCAPNG`, `.pcapng`) serialization engine.
//!
//! This module emits standards-compliant `.pcap` and `.pcapng` network capture files over
//! Ethernet (`LINKTYPE_ETHERNET`, 262,144-byte snapshot length) pinned explicitly to deterministic
//! little-endian byte order (`Endianness::Little`). Output paths ending with `.pcap`
//! (case-insensitive) emit classic libpcap captures via [`serialize_classic_pcap`] (automatically
//! selecting nanosecond resolution when any frame timestamp contains sub-microsecond precision, or
//! microsecond resolution otherwise), while `.pcapng` and other extensions emit `PCAPNG` captures
//! with `IfTsResol(9)` nanosecond resolution via [`serialize_pcapng`] and
//! [`serialize_pcapng_with_metadata`].

use crate::ast::{
    DefaultValueSpec, FlowStatement, FrameStatement, Program, Protocol, RunStatement,
    TemplateInvocation,
};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapTsResolution, PcapWriter as ClassicPcapWriter};
use pcap_file::pcapng::PcapNgBlock;
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::pcapng::blocks::enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption};
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::blocks::name_resolution::{
    Ipv4Record, Ipv6Record, NameResolutionBlock, Record,
};
use pcap_file::pcapng::blocks::opt_common::CommonOption;
use pcap_file::{DataLink, Endianness};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default capture snapshot length (256 KiB, matching modern Wireshark/dumpcap defaults).
const DEFAULT_SNAPLEN: u32 = 262_144;

/// Default buffered writer capacity (64 KiB) for streaming capture output.
const STREAM_BUF_CAPACITY: usize = 64 * 1024;

/// Monotonic counter keeping sibling temporary capture filenames unique within a process.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Standard libpcap/PCAPNG link-layer header type for Ethernet II (`LINKTYPE_ETHERNET = 1`).
pub const LINKTYPE_ETHERNET: u32 = 1;

/// Standard libpcap/PCAPNG link-layer header type for Linux cooked capture v2 (`LINKTYPE_LINUX_SLL2 = 276`).
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// Converts a raw numeric link-layer header type (`LINKTYPE_*`) into a `pcap_file::DataLink`.
fn datalink_from_u32(linktype: u32) -> DataLink {
    match linktype {
        LINKTYPE_ETHERNET => DataLink::ETHERNET,
        LINKTYPE_LINUX_SLL2 => DataLink::LINUX_SLL2,
        other => DataLink::from(other),
    }
}

/// Validates that all frames in a classic `.pcap` share a single `DataLink` and returns it.
fn resolve_single_classic_linktype(
    mut linktypes: impl Iterator<Item = u32>,
) -> Result<DataLink, String> {
    let Some(first) = linktypes.next() else {
        return Ok(DataLink::ETHERNET);
    };
    for next in linktypes {
        if next != first {
            return Err(alloc::format!(
                "Classic PCAP (.pcap) supports only a single linktype per file (found mixed linktypes {first} and {next}, such as Ethernet and LINUX_SLL2 for MCTP); emit a .pcapng file instead"
            ));
        }
    }
    Ok(datalink_from_u32(first))
}

/// Builds deterministic ordered PCAPNG `IDB` linktypes and a `raw_linktype -> interface_id` map.
///
/// Places `ETHERNET` (`1`) at interface `0` and `LINUX_SLL2` (`276`) at interface `1` when both
/// are present, `LINUX_SLL2` at interface `0` when captures are MCTP-only, and defaults to
/// `ETHERNET` at interface `0` for empty captures.
fn build_pcapng_interfaces(linktypes: &[u32]) -> (Vec<DataLink>, Vec<(u32, u32)>) {
    if linktypes.is_empty() {
        return (vec![DataLink::ETHERNET], vec![(LINKTYPE_ETHERNET, 0)]);
    }
    let has_eth = linktypes.contains(&LINKTYPE_ETHERNET);
    let has_sll2 = linktypes.contains(&LINKTYPE_LINUX_SLL2);
    let mut ordered_raw: Vec<u32> = Vec::new();
    if has_eth {
        ordered_raw.push(LINKTYPE_ETHERNET);
    }
    if has_sll2 {
        ordered_raw.push(LINKTYPE_LINUX_SLL2);
    }
    for &lt in linktypes {
        if !ordered_raw.contains(&lt) {
            ordered_raw.push(lt);
        }
    }
    let datalinks = ordered_raw.iter().copied().map(datalink_from_u32).collect();
    let map = ordered_raw
        .into_iter()
        .enumerate()
        .map(|(idx, lt)| (lt, idx as u32))
        .collect();
    (datalinks, map)
}

/// Looks up the PCAPNG `interface_id` for `linktype` inside `map`.
fn lookup_interface_id(map: &[(u32, u32)], linktype: u32) -> u32 {
    map.iter()
        .find_map(|&(lt, id)| (lt == linktype).then_some(id))
        .unwrap_or(0)
}

/// Returns `true` when `name` matches the reverse decompiler's synthetic `host<1..N>` identifiers.
fn is_synthetic_reverse_host_name(name: &str) -> bool {
    let Some(digits) = name.strip_prefix("host") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates that `packet_len` fits within the 262,144-byte capture `DEFAULT_SNAPLEN` bound.
fn checked_snaplen(packet_len: usize, container: &str) -> Result<u32, String> {
    if packet_len > DEFAULT_SNAPLEN as usize {
        return Err(alloc::format!(
            "Frame length ({packet_len} bytes) exceeds maximum {container} snaplen ({DEFAULT_SNAPLEN} bytes)"
        ));
    }
    u32::try_from(packet_len)
        .map_err(|_| alloc::format!("Frame exceeds maximum 32-bit {container} packet length"))
}

/// Pre-analyzed capture header parameters derived statically from a [`Program`] AST before
/// streaming frame #1 to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureHeaderPlan {
    /// Timestamp resolution selected for classic `.pcap` output (`MicroSecond` or `NanoSecond`).
    pub classic_ts_resolution: PcapTsResolution,
    /// Single linktype required for classic `.pcap` output (defaults to [`LINKTYPE_ETHERNET`]).
    pub classic_linktype: u32,
    /// Distinct ordered linktypes discovered across reachable statements for `PCAPNG` IDB emission.
    pub pcapng_linktypes: Vec<u32>,
    /// Populated when reachable statements mix incompatible linktypes for classic `.pcap` output.
    pub classic_linktype_error: Option<String>,
}

/// Returns `true` when `protocol` emits `LINUX_SLL2` (`276`) frames rather than Ethernet II.
const fn protocol_linktype(protocol: Protocol) -> u32 {
    match protocol {
        Protocol::Mctp | Protocol::Mctpc | Protocol::Pldm | Protocol::Spdm | Protocol::Nvmemi => {
            LINKTYPE_LINUX_SLL2
        }
        _ => LINKTYPE_ETHERNET,
    }
}

/// Checks whether the flat `config.default_wait` setting requires nanosecond timestamps.
fn default_wait_needs_nanos(program: &Program<'_>) -> bool {
    match program.config.default_wait.as_ref() {
        Some(DefaultValueSpec::Fixed(ns)) => !ns.is_multiple_of(1_000),
        Some(DefaultValueSpec::Random(_)) => true,
        None => false,
    }
}

/// Mutable state walked by [`analyze_capture_header`] across reachable AST statements.
struct HeaderPlanScan<'a> {
    /// Whether any reachable frame or `wait` expression requires nanosecond classic `.pcap` magic.
    needs_nanos: bool,
    /// Distinct raw linktypes observed in traversal order.
    linktypes: Vec<u32>,
    /// Active flow-call stack preventing infinite recursion on programmatic cyclic ASTs.
    visiting: HashSet<&'a str>,
}

impl<'a> HeaderPlanScan<'a> {
    /// Records one reachable [`FrameStatement`]'s linktype and timestamp-resolution requirement.
    fn inspect_frame(
        &mut self,
        program: &Program<'a>,
        stmt: &FrameStatement<'a>,
        proto_params: &HashMap<&str, Protocol>,
    ) {
        let eff_protocol = stmt
            .protocol_param
            .and_then(|name| {
                proto_params
                    .get(name.to_ascii_lowercase().as_str())
                    .copied()
            })
            .unwrap_or(stmt.protocol);
        let lt = protocol_linktype(eff_protocol);
        if !self.linktypes.contains(&lt) {
            self.linktypes.push(lt);
        }
        let needs_nanos = stmt.wait_random
            || stmt
                .wait
                .is_some_and(|wait_ns| !wait_ns.is_multiple_of(1_000))
            || (stmt.wait.is_none()
                && (stmt.bindings.iter().any(|b| {
                    b.slot == "wait" && matches!(b.value, crate::ast::FieldBindingValue::Random)
                }) || default_wait_needs_nanos(program)));
        if needs_nanos {
            self.needs_nanos = true;
        }
    }

    /// Scans a [`TemplateInvocation`]'s arguments for sub-microsecond durations and enters the flow.
    fn inspect_invocation(
        &mut self,
        program: &Program<'a>,
        inv: &TemplateInvocation<'a>,
        outer_proto_params: &HashMap<String, Protocol>,
    ) {
        for arg in &inv.args {
            if let crate::ast::Argument::DurationNs(ns) = arg
                && !ns.is_multiple_of(1_000)
            {
                self.needs_nanos = true;
            }
        }
        let Some(flow) = program
            .flows
            .iter()
            .find(|candidate| candidate.name.eq_ignore_ascii_case(inv.name))
        else {
            return;
        };
        if !self.visiting.insert(flow.name) {
            return;
        }
        if inv
            .args
            .iter()
            .any(|arg| matches!(arg, crate::ast::Argument::Random))
            && flow_has_param_wait(flow)
        {
            self.needs_nanos = true;
        }
        let mut inner_proto_params: HashMap<String, Protocol> = HashMap::new();
        let mut inner_proto_refs: HashMap<&str, Protocol> = HashMap::new();
        for (idx, param_name) in flow.params.iter().enumerate() {
            let bound = match inv.args.get(idx) {
                Some(crate::ast::Argument::Protocol(proto)) => Some(*proto),
                Some(crate::ast::Argument::Variable(var_name)) => outer_proto_params
                    .get(&var_name.to_ascii_lowercase())
                    .copied(),
                _ => None,
            };
            if let Some(proto) = bound {
                inner_proto_params.insert(param_name.to_ascii_lowercase(), proto);
            }
        }
        for (k, &v) in &inner_proto_params {
            inner_proto_refs.insert(k.as_str(), v);
        }
        if flow.body.is_empty() && !flow.statements.is_empty() {
            for stmt in &flow.statements {
                self.inspect_frame(program, stmt, &inner_proto_refs);
            }
        } else {
            self.inspect_flow_stmts(program, &flow.body, &inner_proto_params, &inner_proto_refs);
        }
        self.visiting.remove(flow.name);
    }

    /// Recursively walks reachable [`FlowStatement`] items inside a flow definition.
    fn inspect_flow_stmts(
        &mut self,
        program: &Program<'a>,
        stmts: &[FlowStatement<'a>],
        proto_params_owned: &HashMap<String, Protocol>,
        proto_params: &HashMap<&str, Protocol>,
    ) {
        for item in stmts {
            match item {
                FlowStatement::Frame(stmt) => self.inspect_frame(program, stmt, proto_params),
                FlowStatement::Invocation(inv) => {
                    self.inspect_invocation(program, inv, proto_params_owned);
                }
                FlowStatement::Wait {
                    duration_ns,
                    random,
                    ..
                } => {
                    if *random || duration_ns.is_some_and(|ns| !ns.is_multiple_of(1_000)) {
                        self.needs_nanos = true;
                    }
                }
                FlowStatement::Copies { count, body, .. }
                | FlowStatement::Iterations { count, body, .. } => {
                    if *count > 0 {
                        self.inspect_flow_stmts(program, body, proto_params_owned, proto_params);
                    }
                }
            }
        }
    }

    /// Recursively walks reachable [`RunStatement`] items inside `program.compile_block`.
    fn inspect_run_stmts(&mut self, program: &Program<'a>, stmts: &[RunStatement<'a>]) {
        let empty_owned = HashMap::new();
        let empty_refs = HashMap::new();
        for item in stmts {
            match item {
                RunStatement::Frame(stmt) => self.inspect_frame(program, stmt, &empty_refs),
                RunStatement::Invocation(inv) => {
                    self.inspect_invocation(program, inv, &empty_owned);
                }
                RunStatement::Wait {
                    duration_ns,
                    random,
                    ..
                } => {
                    if *random || duration_ns.is_some_and(|ns| !ns.is_multiple_of(1_000)) {
                        self.needs_nanos = true;
                    }
                }
                RunStatement::Copies { count, body, .. }
                | RunStatement::Iterations { count, body, .. } => {
                    if *count > 0 {
                        self.inspect_run_stmts(program, body);
                    }
                }
            }
        }
    }
}

/// Returns `true` when any frame inside `flow` binds its `wait` slot to a parameter.
fn flow_has_param_wait(flow: &crate::ast::FlowDef<'_>) -> bool {
    let stmt_has = |stmt: &FrameStatement<'_>| {
        stmt.bindings
            .iter()
            .any(|b| b.slot == "wait" && matches!(b.value, crate::ast::FieldBindingValue::Param(_)))
    };
    fn walk_body(
        stmts: &[FlowStatement<'_>],
        stmt_has: &dyn Fn(&FrameStatement<'_>) -> bool,
    ) -> bool {
        stmts.iter().any(|item| match item {
            FlowStatement::Frame(stmt) => stmt_has(stmt),
            FlowStatement::Copies { body, .. } | FlowStatement::Iterations { body, .. } => {
                walk_body(body, stmt_has)
            }
            FlowStatement::Wait { .. } | FlowStatement::Invocation(_) => false,
        })
    }
    if flow.body.is_empty() {
        flow.statements.iter().any(stmt_has)
    } else {
        walk_body(&flow.body, &stmt_has)
    }
}

/// Statically analyzes a [`Program`] AST to pick classic `.pcap` timestamp resolution (`µs`/`ns`)
/// and discover linktypes for both single-linktype classic `.pcap` and multi-IDB `PCAPNG` output.
///
/// Any reachable `wait random` or `defaultwait random` chooses `PcapTsResolution::NanoSecond`
/// so random nanosecond waits remain lossless across both `.pcap` and `.pcapng` containers.
///
/// # Errors
/// Reserved for future header-plan validation errors; mixed linktypes are recorded in
/// [`CaptureHeaderPlan::classic_linktype_error`] so `PCAPNG` streaming remains valid.
pub fn analyze_capture_header(program: &Program<'_>) -> Result<CaptureHeaderPlan, String> {
    let mut scan = HeaderPlanScan {
        needs_nanos: false,
        linktypes: Vec::new(),
        visiting: HashSet::new(),
    };
    scan.inspect_run_stmts(program, &program.compile_block);

    let classic_ts_resolution = if scan.needs_nanos {
        PcapTsResolution::NanoSecond
    } else {
        PcapTsResolution::MicroSecond
    };
    let first_linktype = scan.linktypes.first().copied().unwrap_or(LINKTYPE_ETHERNET);
    let (classic_linktype, classic_linktype_error) =
        match resolve_single_classic_linktype(scan.linktypes.iter().copied()) {
            Ok(_) => (first_linktype, None),
            Err(err) => (LINKTYPE_ETHERNET, Some(err)),
        };
    let pcapng_linktypes = if scan.linktypes.is_empty() {
        vec![LINKTYPE_ETHERNET]
    } else {
        scan.linktypes
    };
    Ok(CaptureHeaderPlan {
        classic_ts_resolution,
        classic_linktype,
        pcapng_linktypes,
        classic_linktype_error,
    })
}

/// Returns `true` when `path` refers to the OS null sink (`/dev/null` on Unix or `NUL` on Windows).
#[must_use]
pub fn is_null_device(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path == Path::new("/dev/null")
    }
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        raw.eq_ignore_ascii_case("NUL") || raw.eq_ignore_ascii_case(r"\\.\NUL")
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Atomic same-directory temporary capture file that cleans up automatically on [`Drop`] unless
/// [`Self::commit`] renames it into place.
///
/// Writes directly to `/dev/null` (Unix) or `NUL` (Windows) without creating a temporary sibling
/// file or performing a rename.
pub struct AtomicOutputFile {
    /// Final destination path requested by the caller.
    target_path: PathBuf,
    /// Sibling temporary file path (`None` when writing directly to a null device).
    temp_path: Option<PathBuf>,
    /// Tracks whether ownership transitioned via [`Self::commit`].
    committed: bool,
}

impl AtomicOutputFile {
    /// Opens a writable temporary file in `target_path`'s directory (or `target_path` itself when
    /// it is `/dev/null` or `NUL`) and returns `(guard, file)`.
    ///
    /// # Errors
    /// Returns a descriptive `String` error if creating the destination or temporary file fails.
    pub fn open(target_path: &Path) -> Result<(Self, File), String> {
        if is_null_device(target_path) {
            let file = OpenOptions::new()
                .write(true)
                .open(target_path)
                .map_err(|error| {
                    alloc::format!(
                        "Failed to open output sink '{}': {}",
                        target_path.display(),
                        error
                    )
                })?;
            return Ok((
                Self {
                    target_path: target_path.to_path_buf(),
                    temp_path: None,
                    committed: true,
                },
                file,
            ));
        }

        let parent = target_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_stem = target_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("capture");
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |dur| dur.as_nanos());

        for attempt in 0u32..32 {
            let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name = alloc::format!(".{file_stem}.frasm-tmp-{pid}-{nanos}-{seq}-{attempt}");
            let candidate = parent.join(temp_name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    return Ok((
                        Self {
                            target_path: target_path.to_path_buf(),
                            temp_path: Some(candidate),
                            committed: false,
                        },
                        file,
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(alloc::format!(
                        "Failed to create temporary output file in '{}': {}",
                        parent.display(),
                        error
                    ));
                }
            }
        }
        Err(alloc::format!(
            "Failed to allocate a unique temporary file in '{}' after 32 attempts",
            parent.display()
        ))
    }

    /// Atomically renames the closed temporary file over the final target path.
    ///
    /// Callers must finish and drop the paired [`File`] before invoking `commit`.
    ///
    /// # Errors
    /// Returns a descriptive `String` error if renaming fails; the temporary file is removed.
    pub fn commit(mut self) -> Result<(), String> {
        let Some(temp_path) = self.temp_path.take() else {
            self.committed = true;
            return Ok(());
        };
        if let Err(error) = std::fs::rename(&temp_path, &self.target_path) {
            let _ = std::fs::remove_file(&temp_path);
            self.committed = true;
            return Err(alloc::format!(
                "Failed to finalize output file '{}': {}",
                self.target_path.display(),
                error
            ));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicOutputFile {
    fn drop(&mut self) {
        if !self.committed
            && let Some(ref temp_path) = self.temp_path
        {
            let _ = std::fs::remove_file(temp_path);
        }
    }
}

/// Streaming classic libpcap (`.pcap`) sink writing frames directly through a 64 KiB `BufWriter`.
pub struct StreamingClassicPcapSink<W: Write> {
    /// Underlying buffered classic libpcap writer.
    writer: ClassicPcapWriter<BufWriter<W>>,
    /// Single enforced link-layer header type (`LINKTYPE_*`).
    expected_linktype: u32,
}

impl<W: Write> StreamingClassicPcapSink<W> {
    /// Initializes a streaming classic libpcap writer header on `inner`.
    ///
    /// # Errors
    /// Returns a `String` error if writing the 24-byte global header fails.
    pub fn new(inner: W, linktype: u32, ts_resolution: PcapTsResolution) -> Result<Self, String> {
        let header = PcapHeader {
            datalink: datalink_from_u32(linktype),
            snaplen: DEFAULT_SNAPLEN,
            ts_resolution,
            endianness: Endianness::Little,
            ..PcapHeader::default()
        };
        let buf = BufWriter::with_capacity(STREAM_BUF_CAPACITY, inner);
        let writer = ClassicPcapWriter::with_header(buf, header).map_err(|error| {
            alloc::format!("Failed to initialize classic PCAP writer: {}", error)
        })?;
        Ok(Self {
            writer,
            expected_linktype: linktype,
        })
    }

    /// Flushes all buffered bytes and returns the underlying writer `W`.
    ///
    /// # Errors
    /// Returns a descriptive `String` error if flushing fails.
    pub fn finish(self) -> Result<W, String> {
        let mut buf = self.writer.into_inner();
        buf.flush()
            .map_err(|error| alloc::format!("Failed to flush classic PCAP output: {}", error))?;
        buf.into_inner()
            .map_err(|error| alloc::format!("Failed to finalize classic PCAP buffer: {}", error))
    }
}

impl<W: Write> crate::backend::FrameSink for StreamingClassicPcapSink<W> {
    fn emit_frame(&mut self, frame: crate::backend::CompiledFrame) -> Result<(), String> {
        if frame.linktype != self.expected_linktype {
            return Err(alloc::format!(
                "Classic PCAP (.pcap) supports only a single linktype per file (found mixed linktypes {} and {}); emit a .pcapng file instead",
                self.expected_linktype,
                frame.linktype
            ));
        }
        let ts_sec = frame.timestamp_ns / 1_000_000_000;
        if ts_sec > u64::from(u32::MAX) {
            return Err(alloc::format!(
                "Classic PCAP timestamp ({ts_sec}s) exceeds the 32-bit unsigned Unix seconds limit ({}); emit a .pcapng file or lower capturestart",
                u32::MAX
            ));
        }
        let orig_len = checked_snaplen(frame.data.len(), "PCAP")?;
        let packet = PcapPacket::new(
            Duration::from_nanos(frame.timestamp_ns),
            orig_len,
            Cow::Borrowed(frame.data.as_slice()),
        )
        .map_err(|error| alloc::format!("Invalid classic PCAP packet: {}", error))?;
        self.writer
            .write_packet(&packet)
            .map(|_| ())
            .map_err(|error| alloc::format!("Failed to write classic PCAP packet: {}", error))
    }
}

/// Streaming multi-IDB `PCAPNG` sink writing Enhanced Packet Blocks directly through a 64 KiB `BufWriter`.
pub struct StreamingPcapNgSink<W: Write> {
    /// Underlying buffered `PCAPNG` writer.
    writer: PcapNgWriter<BufWriter<W>>,
    /// Mapping from raw `LINKTYPE_*` values to emitted `interface_id` indices.
    iface_map: Vec<(u32, u32)>,
}

impl<W: Write> StreamingPcapNgSink<W> {
    /// Initializes a streaming `PCAPNG` writer emitting `SHB`, ordered `IDB`s, and optional `NRB`.
    ///
    /// # Errors
    /// Returns a `String` error if writing header blocks fails.
    pub fn new(
        inner: W,
        hosts: &[(String, IpAddr)],
        raw_linktypes: &[u32],
    ) -> Result<Self, String> {
        let buf = BufWriter::with_capacity(STREAM_BUF_CAPACITY, inner);
        let mut writer = PcapNgWriter::with_endianness(buf, Endianness::Little)
            .map_err(|error| alloc::format!("Failed to initialize PCAPNG writer: {}", error))?;
        let (interfaces, iface_map) = build_pcapng_interfaces(raw_linktypes);
        for linktype in interfaces {
            let interface = InterfaceDescriptionBlock {
                linktype,
                snaplen: DEFAULT_SNAPLEN,
                options: vec![InterfaceDescriptionOption::IfTsResol(
                    InterfaceTsResolution::NANO,
                )],
            };
            writer
                .write_block(&interface.into_block())
                .map_err(|error| {
                    alloc::format!("Failed to write PCAPNG interface block: {}", error)
                })?;
        }
        write_pcapng_nrb(&mut writer, hosts)?;
        Ok(Self { writer, iface_map })
    }

    /// Flushes all buffered bytes and returns the underlying writer `W`.
    ///
    /// # Errors
    /// Returns a descriptive `String` error if flushing fails.
    pub fn finish(self) -> Result<W, String> {
        let mut buf = self.writer.into_inner();
        buf.flush()
            .map_err(|error| alloc::format!("Failed to flush PCAPNG output: {}", error))?;
        buf.into_inner()
            .map_err(|error| alloc::format!("Failed to finalize PCAPNG buffer: {}", error))
    }
}

impl<W: Write> crate::backend::FrameSink for StreamingPcapNgSink<W> {
    fn emit_frame(&mut self, frame: crate::backend::CompiledFrame) -> Result<(), String> {
        let original_len = checked_snaplen(frame.data.len(), "PCAPNG")?;
        let options = match frame.comment.as_deref() {
            Some(text) if !text.is_empty() => {
                vec![EnhancedPacketOption::Common(CommonOption::Comment(
                    Cow::Borrowed(text),
                ))]
            }
            _ => vec![],
        };
        let interface_id = lookup_interface_id(&self.iface_map, frame.linktype);
        let packet_block = EnhancedPacketBlock {
            interface_id,
            timestamp: Duration::from_nanos(frame.timestamp_ns),
            original_len,
            data: Cow::Borrowed(frame.data.as_slice()),
            options,
        };
        self.writer
            .write_block(&packet_block.into_block())
            .map(|_| ())
            .map_err(|error| alloc::format!("Failed to write PCAPNG packet block: {}", error))
    }
}

/// Writes a `PCAPNG` `NameResolutionBlock` skipping synthetic `reverse` `host<N>` identifiers.
fn write_pcapng_nrb<W: Write>(
    writer: &mut PcapNgWriter<W>,
    hosts: &[(String, IpAddr)],
) -> Result<(), String> {
    if hosts.is_empty() {
        return Ok(());
    }
    let mut records = Vec::with_capacity(hosts.len());
    for (name, ip) in hosts {
        if name.is_empty() || is_synthetic_reverse_host_name(name) {
            continue;
        }
        let record = match ip {
            IpAddr::V4(ipv4) => Record::Ipv4(Ipv4Record {
                ip_addr: *ipv4,
                names: vec![Cow::Borrowed(name.as_str())],
            }),
            IpAddr::V6(ipv6) => Record::Ipv6(Ipv6Record {
                ip_addr: *ipv6,
                names: vec![Cow::Borrowed(name.as_str())],
            }),
        };
        records.push(record);
    }
    if !records.is_empty() {
        let name_resolution_block = NameResolutionBlock {
            records,
            options: vec![],
        };
        writer
            .write_block(&name_resolution_block.into_block())
            .map_err(|error| {
                alloc::format!("Failed to write PCAPNG name resolution block: {}", error)
            })?;
    }
    Ok(())
}

/// Serializes `(frame_bytes, timestamp_ns)` items into an in-memory classic libpcap (`.pcap`) buffer.
fn serialize_classic_pcap_slice<'a, I>(
    frames: I,
    count: usize,
    payload_hint: usize,
    datalink: DataLink,
) -> Result<Vec<u8>, String>
where
    I: Iterator<Item = (&'a [u8], u64)> + Clone,
{
    let ts_resolution = if frames
        .clone()
        .any(|(_, timestamp_ns)| timestamp_ns % 1_000 != 0)
    {
        PcapTsResolution::NanoSecond
    } else {
        PcapTsResolution::MicroSecond
    };
    let header = PcapHeader {
        datalink,
        snaplen: DEFAULT_SNAPLEN,
        ts_resolution,
        endianness: Endianness::Little,
        ..PcapHeader::default()
    };
    let mut buffer = Vec::with_capacity(24 + count * 16 + payload_hint);
    let mut writer = ClassicPcapWriter::with_header(&mut buffer, header)
        .map_err(|error| alloc::format!("Failed to initialize classic PCAP writer: {}", error))?;

    for (packet_data, ts_nanos_total) in frames {
        let ts_sec = ts_nanos_total / 1_000_000_000;
        if ts_sec > u64::from(u32::MAX) {
            return Err(alloc::format!(
                "Classic PCAP timestamp ({ts_sec}s) exceeds the 32-bit unsigned Unix seconds limit ({}); emit a .pcapng file or lower capturestart",
                u32::MAX
            ));
        }
        let orig_len = checked_snaplen(packet_data.len(), "PCAP")?;
        let packet = PcapPacket::new(
            Duration::from_nanos(ts_nanos_total),
            orig_len,
            Cow::Borrowed(packet_data),
        )
        .map_err(|error| alloc::format!("Invalid classic PCAP packet: {}", error))?;
        writer
            .write_packet(&packet)
            .map_err(|error| alloc::format!("Failed to write classic PCAP packet: {}", error))?;
    }
    Ok(buffer)
}

/// Serializes `(frame_bytes, timestamp_ns)` tuples into an in-memory classic libpcap (`.pcap`) buffer.
///
/// Uses `TsResolution::NanoSecond` if any frame timestamp is not an exact multiple of `1,000 ns`,
/// or `TsResolution::MicroSecond` otherwise, with `DataLink::ETHERNET` and `snaplen = 262144`.
///
/// # Examples
/// ```
/// use frameassembly::pcap::serialize_classic_pcap;
///
/// let bytes = serialize_classic_pcap(&[(vec![0u8; 60], 0)]).unwrap();
/// assert!(bytes.len() >= 24 + 16 + 60);
/// ```
///
/// # Errors
/// Returns a descriptive `String` error if header or packet serialization fails.
pub fn serialize_classic_pcap(frames: &[(Vec<u8>, u64)]) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _)| frame_bytes.len())
        .sum();
    serialize_classic_pcap_slice(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns)| (frame_bytes.as_slice(), *timestamp_ns)),
        frames.len(),
        payload_hint,
        DataLink::ETHERNET,
    )
}

/// Serializes `(frame_bytes, timestamp_ns, linktype)` tuples into an in-memory classic `.pcap`
/// buffer, rejecting mixed-linktype captures with an actionable `.pcapng` suggestion.
///
/// # Errors
/// Returns a descriptive `String` error if frames mix multiple linktypes or serialization fails.
pub fn serialize_classic_pcap_with_linktypes(
    frames: &[(Vec<u8>, u64, u32)],
) -> Result<Vec<u8>, String> {
    let datalink = resolve_single_classic_linktype(frames.iter().map(|(_, _, lt)| *lt))?;
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _)| frame_bytes.len())
        .sum();
    serialize_classic_pcap_slice(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns, _)| (frame_bytes.as_slice(), *timestamp_ns)),
        frames.len(),
        payload_hint,
        datalink,
    )
}

/// Serializes frame slices with optional packet comments, per-frame linktypes, and host NRB records into `PCAPNG`.
fn serialize_pcapng_iter<'a, I>(
    frames: I,
    count: usize,
    payload_hint: usize,
    hosts: &[(String, IpAddr)],
    raw_linktypes: &[u32],
) -> Result<Vec<u8>, String>
where
    I: Iterator<Item = (&'a [u8], u64, Option<&'a str>, u32)>,
{
    let mut buffer = Vec::with_capacity(128 + count * 32 + payload_hint);
    let mut writer = PcapNgWriter::with_endianness(&mut buffer, Endianness::Little)
        .map_err(|error| alloc::format!("Failed to initialize PCAPNG writer: {}", error))?;

    let (interfaces, iface_map) = build_pcapng_interfaces(raw_linktypes);
    for linktype in interfaces {
        let interface = InterfaceDescriptionBlock {
            linktype,
            snaplen: DEFAULT_SNAPLEN,
            options: vec![InterfaceDescriptionOption::IfTsResol(
                InterfaceTsResolution::NANO,
            )],
        };
        writer
            .write_block(&interface.into_block())
            .map_err(|error| alloc::format!("Failed to write PCAPNG interface block: {}", error))?;
    }

    write_pcapng_nrb(&mut writer, hosts)?;

    for (packet_data, ts_nanos_total, comment, linktype) in frames {
        let original_len = checked_snaplen(packet_data.len(), "PCAPNG")?;
        let options = match comment {
            Some(text) if !text.is_empty() => {
                vec![EnhancedPacketOption::Common(CommonOption::Comment(
                    Cow::Borrowed(text),
                ))]
            }
            _ => vec![],
        };
        let interface_id = lookup_interface_id(&iface_map, linktype);
        let packet_block = EnhancedPacketBlock {
            interface_id,
            timestamp: Duration::from_nanos(ts_nanos_total),
            original_len,
            data: Cow::Borrowed(packet_data),
            options,
        };
        writer
            .write_block(&packet_block.into_block())
            .map_err(|error| alloc::format!("Failed to write PCAPNG packet block: {}", error))?;
    }
    Ok(buffer)
}

/// Serializes `(frame_bytes, timestamp_ns)` tuples into an in-memory `PCAPNG` (`.pcapng`) buffer.
///
/// Emits a `SectionHeaderBlock`, an Ethernet `InterfaceDescriptionBlock` (`snaplen = 262144`,
/// `IfTsResol(9)` nanosecond resolution), and one `EnhancedPacketBlock` per frame.
///
/// # Examples
/// ```
/// use frameassembly::pcap::serialize_pcapng;
///
/// let bytes = serialize_pcapng(&[(vec![0u8; 60], 0)]).unwrap();
/// assert_eq!(&bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
/// ```
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng(frames: &[(Vec<u8>, u64)]) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _)| frame_bytes.len())
        .sum();
    serialize_pcapng_iter(
        frames.iter().map(|(frame_bytes, timestamp_ns)| {
            (
                frame_bytes.as_slice(),
                *timestamp_ns,
                None,
                LINKTYPE_ETHERNET,
            )
        }),
        frames.len(),
        payload_hint,
        &[],
        &[],
    )
}

/// Serializes `(frame_bytes, timestamp_ns, comment)` tuples into an in-memory `PCAPNG` buffer,
/// emitting a `NameResolutionBlock` for declared host IP mappings and per-packet `Comment` options.
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng_with_metadata(
    frames: &[(Vec<u8>, u64, Option<String>)],
    hosts: &[(String, IpAddr)],
) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _)| frame_bytes.len())
        .sum();
    serialize_pcapng_iter(
        frames.iter().map(|(frame_bytes, timestamp_ns, comment)| {
            (
                frame_bytes.as_slice(),
                *timestamp_ns,
                comment.as_deref(),
                LINKTYPE_ETHERNET,
            )
        }),
        frames.len(),
        payload_hint,
        hosts,
        &[],
    )
}

/// Serializes `(frame_bytes, timestamp_ns, comment, linktype)` tuples into a multi-IDB `PCAPNG`
/// buffer emitting one `InterfaceDescriptionBlock` per distinct `linktype`.
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng_with_linktypes(
    frames: &[(Vec<u8>, u64, Option<String>, u32)],
    hosts: &[(String, IpAddr)],
) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _, _)| frame_bytes.len())
        .sum();
    let linktypes: Vec<u32> = frames.iter().map(|(_, _, _, lt)| *lt).collect();
    serialize_pcapng_iter(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns, comment, lt)| {
                (
                    frame_bytes.as_slice(),
                    *timestamp_ns,
                    comment.as_deref(),
                    *lt,
                )
            }),
        frames.len(),
        payload_hint,
        hosts,
        &linktypes,
    )
}

/// Writes `(frame_bytes, timestamp_ns)` tuples to `path`, selecting classic libpcap (`.pcap`) when
/// `path` ends with `.pcap` (case-insensitive) and `PCAPNG` otherwise.
///
/// # Errors
/// Returns a descriptive `String` error if serialization or file writing fails.
pub fn write_capture_file(frames: &[(Vec<u8>, u64)], path: &str) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        serialize_classic_pcap(frames)?
    } else {
        serialize_pcapng(frames)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Writes `(frame_bytes, timestamp_ns, comment)` tuples and host IP mappings to `path`, selecting
/// classic libpcap (`.pcap`) when `path` ends with `.pcap` (case-insensitive) and metadata-rich
/// `PCAPNG` otherwise.
///
/// # Errors
/// Returns a descriptive `String` error if serialization or file writing fails.
pub fn write_capture_file_with_metadata(
    frames: &[(Vec<u8>, u64, Option<String>)],
    hosts: &[(String, IpAddr)],
    path: &str,
) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        let payload_hint: usize = frames
            .iter()
            .map(|(frame_bytes, _, _)| frame_bytes.len())
            .sum();
        serialize_classic_pcap_slice(
            frames
                .iter()
                .map(|(frame_bytes, timestamp_ns, _)| (frame_bytes.as_slice(), *timestamp_ns)),
            frames.len(),
            payload_hint,
            DataLink::ETHERNET,
        )?
    } else {
        serialize_pcapng_with_metadata(frames, hosts)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Writes `(frame_bytes, timestamp_ns, comment, linktype)` tuples and host IP mappings to `path`,
/// emitting single-linktype classic `.pcap` (rejecting mixed linktypes) or multi-IDB `PCAPNG`.
///
/// # Errors
/// Returns a descriptive `String` error if mixed linktypes target `.pcap` or writing fails.
pub fn write_capture_file_with_linktypes(
    frames: &[(Vec<u8>, u64, Option<String>, u32)],
    hosts: &[(String, IpAddr)],
    path: &str,
) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        let datalink = resolve_single_classic_linktype(frames.iter().map(|(_, _, _, lt)| *lt))?;
        let payload_hint: usize = frames
            .iter()
            .map(|(frame_bytes, _, _, _)| frame_bytes.len())
            .sum();
        serialize_classic_pcap_slice(
            frames
                .iter()
                .map(|(frame_bytes, timestamp_ns, _, _)| (frame_bytes.as_slice(), *timestamp_ns)),
            frames.len(),
            payload_hint,
            datalink,
        )?
    } else {
        serialize_pcapng_with_linktypes(frames, hosts)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Unit tests for classic libpcap and PCAPNG serialization headers and metadata blocks.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    /// Verifies microsecond and nanosecond magic bytes in classic libpcap output.
    #[test]
    fn test_serialize_classic_pcap_usec_and_nsec_magic() {
        let usec_pcap = serialize_classic_pcap(&[(vec![0u8; 60], 1_000_000)]).unwrap();
        assert!(matches!(
            &usec_pcap[0..4],
            [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4]
        ));

        let nsec_pcap = serialize_classic_pcap(&[(vec![0u8; 60], 1_500)]).unwrap();
        assert!(matches!(
            &nsec_pcap[0..4],
            [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]
        ));
    }

    /// Verifies PCAPNG section header magic bytes plus NRB and per-packet comment blocks.
    #[test]
    fn test_serialize_pcapng_shb_magic_and_metadata_blocks() {
        let pcapng_bytes = serialize_pcapng(&[(vec![0u8; 60], 0)]).unwrap();
        assert_eq!(&pcapng_bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

        let frames = vec![(vec![0u8; 60], 1_000, Some("SYN probe".to_string()))];
        let hosts = vec![("cli".to_string(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))];
        let metadata_pcapng = serialize_pcapng_with_metadata(&frames, &hosts).unwrap();
        assert_eq!(&metadata_pcapng[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        assert!(metadata_pcapng.windows(3).any(|window| window == b"cli"));
        assert!(
            metadata_pcapng
                .windows(9)
                .any(|window| window == b"SYN probe")
        );
    }
}
