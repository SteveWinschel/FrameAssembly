//! Shadow-state elision and canonical `.frasm` program emitter for the reverse decompiler.
//!
//! This module implements Stage 5 of the FrameAssembly reverse decompilation pipeline
//! ([`emit_frasm_program`]). It emits discovered `host<N>` declarations followed by a single
//! `compile { ... }` block containing chronological inline directional frame statements. While
//! emitting statements, it maintains a shadow copy of the forward compiler's shared
//! [`EndpointPairPorts`] table and canonical 4-tuple [`TcpStreamState`] machine from
//! [`crate::backend::state`] so redundant default fields (`srcport`, `dstport`, `seq`, `acknum`,
//! `ttl`, `win`, and default `10ms` `wait` intervals) are elided cleanly.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write as _};
use std::path::Path;

use crate::ast::{Direction, Protocol, SnmpPduType, TcpFlag, TransportProto};
use crate::backend::is_tcp_protocol;
use crate::backend::state::{
    Canonical4Tuple, DEFAULT_SRC_PORT, EndpointPairPorts, PortPairKey, PortQuery, SctpAssocState,
    TcpStreamState, apply_builder_port_overrides, canonical_4tuple, canonical_host_pair_idx,
    classify_port_transport, default_dst_port, evict_sctp_associations, evict_tcp_connections,
    modular_seq_max, preview_pair_ports, resolve_and_update_pair_ports, rotate_closed_client_port,
    writeback_port_slot,
};
use crate::lexer::Token;
use crate::pcap::AtomicOutputFile;

use super::confidential::{ConfidentialInventory, ConfidentialOptions, LineRedactor};
use super::container::CaptureStreamReader;
use super::oracle::{
    OracleCache, insert_before_wait, statement_parses_raw_hosts, verify_with_oracle_cached,
};
use super::topology::{
    CaptureTopology, DiscoveredHost, ResolvedFrameEndpoints, StreamingTopology,
    inspect_l2_l3_endpoints,
};
use super::{
    DissectedPacket, ReverseOutput, escape_frasm_string, format_mac_lower, format_payload_modifier,
    l2,
};

/// Buffered UTF-8 output writer backed by [`AtomicOutputFile`] for atomic rename on commit.
struct AtomicFrasmWriter {
    /// Buffered writer wrapping the temporary sibling file (or null sink device).
    writer: Option<BufWriter<File>>,
    /// RAII temporary-file guard committed after `writer` is flushed and dropped.
    guard: Option<AtomicOutputFile>,
    /// Final destination path used in error diagnostics.
    target_path: std::path::PathBuf,
}

impl AtomicFrasmWriter {
    /// Opens an atomic writer for `target_path`, reusing [`AtomicOutputFile::open`].
    fn create(target_path: &Path) -> Result<Self, String> {
        let (guard, file) = AtomicOutputFile::open(target_path)?;
        Ok(Self {
            writer: Some(BufWriter::with_capacity(64 * 1024, file)),
            guard: Some(guard),
            target_path: target_path.to_path_buf(),
        })
    }

    /// Writes a UTF-8 slice to the buffered output file.
    fn write_str(&mut self, text: &str) -> Result<(), String> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| String::from("Output writer already closed"))?;
        writer.write_all(text.as_bytes()).map_err(|err| {
            format!(
                "Failed writing output '{}': {err}",
                self.target_path.display()
            )
        })
    }

    /// Flushes and drops the buffered writer, then atomically commits [`AtomicOutputFile`].
    fn commit(mut self) -> Result<(), String> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush().map_err(|err| {
                format!(
                    "Failed flushing output '{}': {err}",
                    self.target_path.display()
                )
            })?;
            drop(writer);
        }
        if let Some(guard) = self.guard.take() {
            guard.commit()?;
        }
        Ok(())
    }
}

/// Streaming 2-pass reverse decompiler writing canonical lowercase `.frasm` directly to `out_path`
/// with zero total frame or file-size cap and bounded memory.
///
/// # Errors
/// Returns an error string if the input capture cannot be opened/parsed or writing `out_path` fails.
pub fn stream_reverse_capture_file(
    input_path: &Path,
    out_path: &Path,
) -> Result<ReverseOutput, String> {
    let file = File::open(input_path).map_err(|err| {
        format!(
            "Failed to open capture file '{}': {err}",
            input_path.display()
        )
    })?;
    let mut capture_reader = CaptureStreamReader::new(file)?;

    // Pass 1: L2/L3-only host discovery (zero L7 dissection, zero oracle).
    let mut topology = StreamingTopology::new();
    let mut tx_offload_frames = 0u64;
    while let Some(frame) = capture_reader.next_frame()? {
        let info = inspect_l2_l3_endpoints(&frame);
        topology.observe_info(&info);
    }
    let mut warnings = capture_reader.finalize_warnings();
    topology.finalize_pass1();

    // Pass 2: Rewind and stream verified statements via a 1-packet lookahead slot.
    capture_reader.rewind()?;
    let mut out = AtomicFrasmWriter::create(out_path)?;
    for host in &topology.hosts {
        out.write_str(&format_host_line(host))?;
        out.write_str("\n")?;
    }
    if !topology.hosts.is_empty() {
        out.write_str("\n")?;
    }
    out.write_str("compile {\n")?;

    let mut endpoint_ports: HashMap<PortPairKey, EndpointPairPorts> = HashMap::new();
    let mut tcp_connections: HashMap<Canonical4Tuple, TcpStreamState> = HashMap::new();
    let mut tcp_order: VecDeque<Canonical4Tuple> = VecDeque::new();
    let mut sctp_associations: HashMap<Canonical4Tuple, SctpAssocState> = HashMap::new();
    let mut sctp_order: VecDeque<Canonical4Tuple> = VecDeque::new();
    let mut oracle_cache = OracleCache::default();
    let mut line_buf = String::with_capacity(256);
    let mut packet_count = 0usize;
    let mut hexpayload_count = 0usize;
    let mut warning_count = 0usize;
    const MAX_STREAM_WARNINGS: usize = 64;

    let mut pending: Option<(DissectedPacket, Option<String>)> = None;
    while let Some(mut raw_frame) = capture_reader.next_frame()? {
        let comment = raw_frame.comment.take();
        let pkt = l2::dissect_packet(raw_frame);
        if pkt.tx_offload_checksum {
            tx_offload_frames += 1;
        }
        if let Some((prev_pkt, prev_comment)) = pending.replace((pkt, comment)) {
            let next_ts = pending.as_ref().map(|(next_pkt, _)| next_pkt.timestamp_ns);
            let wait_clause = next_ts
                .and_then(|ts| quantize_wait_delta(ts.saturating_sub(prev_pkt.timestamp_ns)));
            let endpoints = topology.resolve_packet(&prev_pkt);
            let caller = &topology.hosts[endpoints.caller_idx.min(topology.hosts.len() - 1)];
            let callee = &topology.hosts[endpoints.callee_idx.min(topology.hosts.len() - 1)];
            let candidate_body = build_candidate_statement_body(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                wait_clause.as_deref(),
                &endpoint_ports,
                &tcp_connections,
                &sctp_associations,
            );
            let verified = verify_with_oracle_cached(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &candidate_body,
                &mut oracle_cache,
            );
            update_shadow_state_after_statement_bounded(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &verified.statement_body,
                &mut endpoint_ports,
                &mut tcp_connections,
                &mut tcp_order,
                &mut sctp_associations,
                &mut sctp_order,
            );
            let emitted_body = match prev_comment.as_deref().filter(|t| !t.is_empty()) {
                Some(comment_text) => insert_before_wait(
                    &verified.statement_body,
                    &format!("comment \"{}\"", escape_frasm_string(comment_text)),
                ),
                None => verified.statement_body,
            };
            if emitted_body.contains(" hexpayload \"") {
                hexpayload_count += 1;
            }
            if warning_count < MAX_STREAM_WARNINGS
                && let Some(warning) =
                    detect_unredacted_hexpayload_warning(packet_count, &prev_pkt, &emitted_body)
            {
                warnings.push(warning);
                warning_count += 1;
            }
            let arrow = match endpoints.dir {
                Direction::LeftToRight => "->",
                Direction::RightToLeft => "<-",
            };
            line_buf.clear();
            let _ = writeln!(
                line_buf,
                "    {} {arrow} {} {emitted_body}",
                caller.name, callee.name
            );
            out.write_str(&line_buf)?;
            packet_count += 1;
        }
    }

    if let Some((last_pkt, last_comment)) = pending.take() {
        let endpoints = topology.resolve_packet(&last_pkt);
        let caller = &topology.hosts[endpoints.caller_idx.min(topology.hosts.len() - 1)];
        let callee = &topology.hosts[endpoints.callee_idx.min(topology.hosts.len() - 1)];
        let candidate_body = build_candidate_statement_body(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            None,
            &endpoint_ports,
            &tcp_connections,
            &sctp_associations,
        );
        let verified = verify_with_oracle_cached(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &candidate_body,
            &mut oracle_cache,
        );
        update_shadow_state_after_statement_bounded(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &verified.statement_body,
            &mut endpoint_ports,
            &mut tcp_connections,
            &mut tcp_order,
            &mut sctp_associations,
            &mut sctp_order,
        );
        let emitted_body = match last_comment.as_deref().filter(|t| !t.is_empty()) {
            Some(comment_text) => insert_before_wait(
                &verified.statement_body,
                &format!("comment \"{}\"", escape_frasm_string(comment_text)),
            ),
            None => verified.statement_body,
        };
        if emitted_body.contains(" hexpayload \"") {
            hexpayload_count += 1;
        }
        if warning_count < MAX_STREAM_WARNINGS
            && let Some(warning) =
                detect_unredacted_hexpayload_warning(packet_count, &last_pkt, &emitted_body)
        {
            warnings.push(warning);
        }
        let arrow = match endpoints.dir {
            Direction::LeftToRight => "->",
            Direction::RightToLeft => "<-",
        };
        line_buf.clear();
        let _ = writeln!(
            line_buf,
            "    {} {arrow} {} {emitted_body}",
            caller.name, callee.name
        );
        out.write_str(&line_buf)?;
        packet_count += 1;
    }

    out.write_str("}\n")?;
    out.commit()?;

    if tx_offload_frames > 0 {
        warnings.push(format!(
            "Detected OS NIC TX CHECKSUM_PARTIAL offload checksum seed on {tx_offload_frames} frame(s); normalized without emitting badchecksum"
        ));
    }
    if hexpayload_count > 0 {
        warnings.push(format!(
            "{hexpayload_count} reversed packet(s) contain raw 'hexpayload' bytes — inspect hex payloads if redacting confidential data."
        ));
    }

    Ok(ReverseOutput {
        frasm: String::new(),
        packet_count,
        host_count: topology.hosts.len(),
        warnings,
    })
}

/// Streaming 2-pass confidential reverse decompiler (`reverse -c`).
///
/// Pass 1 dissects each frame into a single reusable scratch line to accumulate finalized
/// `host` declarations and exact [`ConfidentialInventory`] counts with zero unredacted temp file
/// written to disk. After `prompt_fn` resolves the key and category toggles, Pass 2 rewinds and
/// redacts every `host` and packet line directly to `out_path` via atomic rename.
///
/// # Errors
/// Returns an error string if the capture cannot be opened/parsed, `prompt_fn` fails, a redacted
/// line fails single-line parsing, or writing `out_path` fails.
pub fn stream_reverse_capture_file_confidential<F>(
    input_path: &Path,
    out_path: &Path,
    prompt_fn: F,
) -> Result<ReverseOutput, String>
where
    F: FnOnce(&ConfidentialInventory) -> Result<ConfidentialOptions, String>,
{
    let file = File::open(input_path).map_err(|err| {
        format!(
            "Failed to open capture file '{}': {err}",
            input_path.display()
        )
    })?;
    let mut capture_reader = CaptureStreamReader::new(file)?;

    // Pass 1: discover topology & scan exact confidential counts in O(1) per-packet RAM.
    let mut topo_pass1 = StreamingTopology::new();
    let mut host_ipv6s: Vec<core::net::Ipv6Addr> = Vec::new();
    let mut inventory = ConfidentialInventory::default();
    let mut snmc_low24: HashMap<[u8; 3], [u8; 3]> = HashMap::new();
    let mut tx_offload_frames = 0u64;

    // Pass 1a: L2/L3 host scan so `hosts` indices match Pass 2 identically.
    while let Some(frame) = capture_reader.next_frame()? {
        let info = inspect_l2_l3_endpoints(&frame);
        topo_pass1.observe_info(&info);
    }
    let mut warnings = capture_reader.finalize_warnings();
    topo_pass1.finalize_pass1();

    for host in &topo_pass1.hosts {
        let host_line = format_host_line(host);
        if let Some(IpAddr::V6(v6)) = host.ip {
            host_ipv6s.push(v6);
        }
        LineRedactor::scan_host_line(&host_line, &mut inventory, &mut snmc_low24)
            .map_err(|err| format!("confidential scan error: {err}"))?;
    }

    // Pass 1b: rewind and dissect packet-by-packet into reusable 1-line scratch string for exact counts.
    capture_reader.rewind()?;
    let mut topo_scan = topo_pass1;
    let mut endpoint_ports: HashMap<PortPairKey, EndpointPairPorts> = HashMap::new();
    let mut tcp_connections: HashMap<Canonical4Tuple, TcpStreamState> = HashMap::new();
    let mut tcp_order: VecDeque<Canonical4Tuple> = VecDeque::new();
    let mut sctp_associations: HashMap<Canonical4Tuple, SctpAssocState> = HashMap::new();
    let mut sctp_order: VecDeque<Canonical4Tuple> = VecDeque::new();
    let mut oracle_cache = OracleCache::default();
    let mut scratch_line = String::with_capacity(256);
    let mut pending: Option<(DissectedPacket, Option<String>)> = None;

    while let Some(mut raw_frame) = capture_reader.next_frame()? {
        let comment = raw_frame.comment.take();
        let pkt = l2::dissect_packet(raw_frame);
        if pkt.tx_offload_checksum {
            tx_offload_frames += 1;
        }
        if let Some((prev_pkt, prev_comment)) = pending.replace((pkt, comment)) {
            let next_ts = pending.as_ref().map(|(next_pkt, _)| next_pkt.timestamp_ns);
            let wait_clause = next_ts
                .and_then(|ts| quantize_wait_delta(ts.saturating_sub(prev_pkt.timestamp_ns)));
            let endpoints = topo_scan.resolve_packet(&prev_pkt);
            let caller = &topo_scan.hosts[endpoints.caller_idx.min(topo_scan.hosts.len() - 1)];
            let callee = &topo_scan.hosts[endpoints.callee_idx.min(topo_scan.hosts.len() - 1)];
            let candidate_body = build_candidate_statement_body(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                wait_clause.as_deref(),
                &endpoint_ports,
                &tcp_connections,
                &sctp_associations,
            );
            let verified = verify_with_oracle_cached(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &candidate_body,
                &mut oracle_cache,
            );
            update_shadow_state_after_statement_bounded(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &verified.statement_body,
                &mut endpoint_ports,
                &mut tcp_connections,
                &mut tcp_order,
                &mut sctp_associations,
                &mut sctp_order,
            );
            let emitted_body = match prev_comment.as_deref().filter(|t| !t.is_empty()) {
                Some(comment_text) => insert_before_wait(
                    &verified.statement_body,
                    &format!("comment \"{}\"", escape_frasm_string(comment_text)),
                ),
                None => verified.statement_body,
            };
            let arrow = match endpoints.dir {
                Direction::LeftToRight => "->",
                Direction::RightToLeft => "<-",
            };
            scratch_line.clear();
            let _ = write!(
                scratch_line,
                "    {} {arrow} {} {emitted_body}",
                caller.name, callee.name
            );
            LineRedactor::scan_statement_line(&scratch_line, &mut inventory, &mut snmc_low24)
                .map_err(|err| format!("confidential scan error: {err}"))?;
        }
    }
    if let Some((last_pkt, last_comment)) = pending.take() {
        let endpoints = topo_scan.resolve_packet(&last_pkt);
        let caller = &topo_scan.hosts[endpoints.caller_idx.min(topo_scan.hosts.len() - 1)];
        let callee = &topo_scan.hosts[endpoints.callee_idx.min(topo_scan.hosts.len() - 1)];
        let candidate_body = build_candidate_statement_body(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            None,
            &endpoint_ports,
            &tcp_connections,
            &sctp_associations,
        );
        let verified = verify_with_oracle_cached(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &candidate_body,
            &mut oracle_cache,
        );
        update_shadow_state_after_statement_bounded(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &verified.statement_body,
            &mut endpoint_ports,
            &mut tcp_connections,
            &mut tcp_order,
            &mut sctp_associations,
            &mut sctp_order,
        );
        let emitted_body = match last_comment.as_deref().filter(|t| !t.is_empty()) {
            Some(comment_text) => insert_before_wait(
                &verified.statement_body,
                &format!("comment \"{}\"", escape_frasm_string(comment_text)),
            ),
            None => verified.statement_body,
        };
        let arrow = match endpoints.dir {
            Direction::LeftToRight => "->",
            Direction::RightToLeft => "<-",
        };
        scratch_line.clear();
        let _ = write!(
            scratch_line,
            "    {} {arrow} {} {emitted_body}",
            caller.name, callee.name
        );
        LineRedactor::scan_statement_line(&scratch_line, &mut inventory, &mut snmc_low24)
            .map_err(|err| format!("confidential scan error: {err}"))?;
    }

    // Interactive prompt callback runs AFTER inventory scan and BEFORE creating output temp file.
    let options = prompt_fn(&inventory)?;
    let mut redactor = LineRedactor::new(options, &host_ipv6s);

    // Pass 2: redact host declarations and each packet line directly into the atomic temp file.
    capture_reader.rewind()?;
    let mut out = AtomicFrasmWriter::create(out_path)?;
    let mut redacted_hosts: Vec<String> = Vec::with_capacity(topo_scan.hosts.len());
    for host in &topo_scan.hosts {
        let host_line = format_host_line(host);
        let redacted_host = redactor
            .redact_host_line(&host_line)
            .map_err(|err| format!("confidential redaction error: {err}"))?;
        out.write_str(&redacted_host)?;
        out.write_str("\n")?;
        redacted_hosts.push(redacted_host);
    }
    if !redacted_hosts.is_empty() {
        out.write_str("\n")?;
    }
    out.write_str("compile {\n")?;

    endpoint_ports.clear();
    tcp_connections.clear();
    tcp_order.clear();
    sctp_associations.clear();
    sctp_order.clear();
    let mut packet_count = 0usize;
    let mut hexpayload_count = 0usize;
    let mut warning_count = 0usize;
    const MAX_STREAM_WARNINGS: usize = 64;
    let mut pending_emit: Option<(DissectedPacket, Option<String>)> = None;

    while let Some(mut raw_frame) = capture_reader.next_frame()? {
        let comment = raw_frame.comment.take();
        let pkt = l2::dissect_packet(raw_frame);
        if let Some((prev_pkt, prev_comment)) = pending_emit.replace((pkt, comment)) {
            let next_ts = pending_emit
                .as_ref()
                .map(|(next_pkt, _)| next_pkt.timestamp_ns);
            let wait_clause = next_ts
                .and_then(|ts| quantize_wait_delta(ts.saturating_sub(prev_pkt.timestamp_ns)));
            let endpoints = topo_scan.resolve_packet(&prev_pkt);
            let caller_idx = endpoints.caller_idx.min(topo_scan.hosts.len() - 1);
            let callee_idx = endpoints.callee_idx.min(topo_scan.hosts.len() - 1);
            let caller = &topo_scan.hosts[caller_idx];
            let callee = &topo_scan.hosts[callee_idx];
            let candidate_body = build_candidate_statement_body(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                wait_clause.as_deref(),
                &endpoint_ports,
                &tcp_connections,
                &sctp_associations,
            );
            let verified = verify_with_oracle_cached(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &candidate_body,
                &mut oracle_cache,
            );
            update_shadow_state_after_statement_bounded(
                &prev_pkt,
                caller,
                callee,
                &endpoints,
                &verified.statement_body,
                &mut endpoint_ports,
                &mut tcp_connections,
                &mut tcp_order,
                &mut sctp_associations,
                &mut sctp_order,
            );
            let emitted_body = match prev_comment.as_deref().filter(|t| !t.is_empty()) {
                Some(comment_text) => insert_before_wait(
                    &verified.statement_body,
                    &format!("comment \"{}\"", escape_frasm_string(comment_text)),
                ),
                None => verified.statement_body,
            };
            let redacted_body = redactor
                .redact_statement_line(&emitted_body)
                .map_err(|err| format!("confidential redaction error: {err}"))?;
            if !statement_parses_raw_hosts(
                &redacted_hosts[caller_idx],
                &redacted_hosts[callee_idx],
                caller_idx == callee_idx,
                endpoints.dir,
                &caller.name,
                &callee.name,
                &redacted_body,
            ) {
                return Err(format!(
                    "confidential redaction produced invalid .frasm statement on packet {}",
                    packet_count + 1
                ));
            }
            if redacted_body.contains(" hexpayload \"") {
                hexpayload_count += 1;
            }
            if warning_count < MAX_STREAM_WARNINGS
                && let Some(warning) =
                    detect_unredacted_hexpayload_warning(packet_count, &prev_pkt, &redacted_body)
            {
                warnings.push(warning);
                warning_count += 1;
            }
            let arrow = match endpoints.dir {
                Direction::LeftToRight => "->",
                Direction::RightToLeft => "<-",
            };
            scratch_line.clear();
            let _ = writeln!(
                scratch_line,
                "    {} {arrow} {} {redacted_body}",
                caller.name, callee.name
            );
            out.write_str(&scratch_line)?;
            packet_count += 1;
        }
    }

    if let Some((last_pkt, last_comment)) = pending_emit.take() {
        let endpoints = topo_scan.resolve_packet(&last_pkt);
        let caller_idx = endpoints.caller_idx.min(topo_scan.hosts.len() - 1);
        let callee_idx = endpoints.callee_idx.min(topo_scan.hosts.len() - 1);
        let caller = &topo_scan.hosts[caller_idx];
        let callee = &topo_scan.hosts[callee_idx];
        let candidate_body = build_candidate_statement_body(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            None,
            &endpoint_ports,
            &tcp_connections,
            &sctp_associations,
        );
        let verified = verify_with_oracle_cached(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &candidate_body,
            &mut oracle_cache,
        );
        update_shadow_state_after_statement_bounded(
            &last_pkt,
            caller,
            callee,
            &endpoints,
            &verified.statement_body,
            &mut endpoint_ports,
            &mut tcp_connections,
            &mut tcp_order,
            &mut sctp_associations,
            &mut sctp_order,
        );
        let emitted_body = match last_comment.as_deref().filter(|t| !t.is_empty()) {
            Some(comment_text) => insert_before_wait(
                &verified.statement_body,
                &format!("comment \"{}\"", escape_frasm_string(comment_text)),
            ),
            None => verified.statement_body,
        };
        let redacted_body = redactor
            .redact_statement_line(&emitted_body)
            .map_err(|err| format!("confidential redaction error: {err}"))?;
        if !statement_parses_raw_hosts(
            &redacted_hosts[caller_idx],
            &redacted_hosts[callee_idx],
            caller_idx == callee_idx,
            endpoints.dir,
            &caller.name,
            &callee.name,
            &redacted_body,
        ) {
            return Err(format!(
                "confidential redaction produced invalid .frasm statement on packet {}",
                packet_count + 1
            ));
        }
        if redacted_body.contains(" hexpayload \"") {
            hexpayload_count += 1;
        }
        if warning_count < MAX_STREAM_WARNINGS
            && let Some(warning) =
                detect_unredacted_hexpayload_warning(packet_count, &last_pkt, &redacted_body)
        {
            warnings.push(warning);
        }
        let arrow = match endpoints.dir {
            Direction::LeftToRight => "->",
            Direction::RightToLeft => "<-",
        };
        scratch_line.clear();
        let _ = writeln!(
            scratch_line,
            "    {} {arrow} {} {redacted_body}",
            caller.name, callee.name
        );
        out.write_str(&scratch_line)?;
        packet_count += 1;
    }

    out.write_str("}\n")?;
    out.commit()?;

    if tx_offload_frames > 0 {
        warnings.push(format!(
            "Detected OS NIC TX CHECKSUM_PARTIAL offload checksum seed on {tx_offload_frames} frame(s); normalized without emitting badchecksum"
        ));
    }
    if hexpayload_count > 0 {
        warnings.push(format!(
            "{hexpayload_count} reversed packet(s) contain raw 'hexpayload' bytes — inspect hex payloads if redacting confidential data."
        ));
    }

    Ok(ReverseOutput {
        frasm: String::new(),
        packet_count,
        host_count: topo_scan.hosts.len(),
        warnings,
    })
}

/// Updates shadow state tables in `O(1)` and enforces bounded closed-first/FIFO connection eviction.
#[allow(
    clippy::too_many_arguments,
    reason = "tracks shadow port, TCP, and SCTP tables alongside FIFO eviction queues"
)]
fn update_shadow_state_after_statement_bounded(
    packet: &DissectedPacket,
    caller: &DiscoveredHost,
    callee: &DiscoveredHost,
    endpoints: &ResolvedFrameEndpoints,
    verified_body: &str,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    tcp_connections: &mut HashMap<Canonical4Tuple, TcpStreamState>,
    tcp_order: &mut VecDeque<Canonical4Tuple>,
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
    sctp_order: &mut VecDeque<Canonical4Tuple>,
) {
    let mut inserted_tcp = None;
    let mut inserted_sctp = None;
    update_shadow_state_after_statement(
        packet,
        caller,
        callee,
        endpoints,
        verified_body,
        endpoint_ports,
        tcp_connections,
        sctp_associations,
        Some(&mut inserted_tcp),
        Some(&mut inserted_sctp),
    );
    if let Some(key) = inserted_tcp {
        tcp_order.push_back(key);
        evict_tcp_connections(tcp_connections, tcp_order);
    }
    if let Some(key) = inserted_sctp {
        sctp_order.push_back(key);
        evict_sctp_associations(sctp_associations, sctp_order);
    }
}

/// Default inter-packet wait interval (`10ms` in nanoseconds) used by the forward compiler.
const DEFAULT_WAIT_NS: u64 = 10_000_000;

/// Default TCP initial sequence number (`1000`) used by the forward compiler.
const DEFAULT_TCP_ISN: u32 = 1000;

/// Default TCP window size (`64240`) used by the forward compiler.
const DEFAULT_TCP_WIN: u16 = 64240;

/// Tracks which universal modifier tokens are already present inside `packet.dissection.tokens`.
#[derive(Debug, Default)]
struct ExistingTokens {
    /// Whether any TCP flag token (`syn`, `ack`, `fin`, `rst`, `psh`, `urg`, `ece`, `cwr`) is present.
    has_tcp_flags: bool,
    /// Whether `mss` is already present.
    has_mss: bool,
    /// Whether `wscale` is already present.
    has_wscale: bool,
    /// Whether `sackperm` is already present.
    has_sack_perm: bool,
    /// Whether `tsval` is already present.
    has_tsval: bool,
    /// Whether `tsecr` is already present.
    has_tsecr: bool,
    /// Whether `tcpao` is already present.
    has_tcp_ao: bool,
    /// Whether `mptcp` is already present.
    has_mptcp: bool,
    /// Whether `sackblock` is already present.
    has_sack_block: bool,
    /// Whether `tcpmd5` is already present.
    has_tcp_md5: bool,
    /// Whether `tfo` is already present.
    has_tfo: bool,
    /// Whether `nochecksum` is already present.
    has_no_checksum: bool,
    /// Whether `badchecksum` is already present.
    has_bad_checksum: bool,
    /// Whether `badipchecksum` is already present.
    has_bad_ip_checksum: bool,
    /// Whether `transport` is already present.
    has_transport: bool,
    /// Whether `srcport` is already present.
    has_srcport: bool,
    /// Whether `dstport` is already present.
    has_dstport: bool,
    /// Whether `seq` or `tsn` is already present.
    has_seq: bool,
    /// Whether `acknum` is already present.
    has_acknum: bool,
    /// Whether `win` is already present.
    has_win: bool,
    /// Whether `urgent` is already present.
    has_urgent: bool,
    /// Whether `srcmac` is already present.
    has_srcmac: bool,
    /// Whether `dstmac` is already present.
    has_dstmac: bool,
    /// Whether `ethertype` is already present.
    has_ethertype: bool,
    /// Whether `vlan` is already present.
    has_vlan: bool,
    /// Whether `qinq` is already present.
    has_qinq: bool,
    /// Whether `mpls` is already present.
    has_mpls: bool,
    /// Whether `fcs` is already present.
    has_fcs: bool,
    /// Whether `badfcs` is already present.
    has_badfcs: bool,
    /// Whether `ttl` is already present.
    has_ttl: bool,
    /// Whether `dscp` is already present.
    has_dscp: bool,
    /// Whether `ecn` is already present.
    has_ecn: bool,
    /// Whether `flowlabel` is already present.
    has_flowlabel: bool,
    /// Whether `ipid` is already present.
    has_ipid: bool,
    /// Whether `df` is already present.
    has_df: bool,
    /// Whether `mf` is already present.
    has_mf: bool,
    /// Whether `fragoffset` is already present.
    has_fragoffset: bool,
    /// Whether `routeralert` is already present.
    has_routeralert: bool,
    /// Whether `payload` or `hexpayload` is already present.
    has_payload: bool,
}

impl ExistingTokens {
    /// Scans `tokens_str` with the FrameAssembly lexer to record already-emitted modifier keywords.
    fn scan(tokens_str: &str) -> Self {
        let mut out = Self::default();
        let mut seen_netflow_ipfix = false;
        let mut seen_tacacs = false;
        let mut seen_eigrp = false;
        let mut seen_srt_or_zep = false;
        for tok in crate::lexer::lex_tokens(tokens_str) {
            match tok {
                Token::Kw("netflow") | Token::Kw("ipfix") => seen_netflow_ipfix = true,
                Token::Kw("tacacs") => seen_tacacs = true,
                Token::Kw("eigrp") => seen_eigrp = true,
                Token::Kw("srt") | Token::Kw("zep") => seen_srt_or_zep = true,
                Token::Kw("ack") if seen_eigrp || seen_srt_or_zep => {}
                Token::Kw("syn")
                | Token::Kw("ack")
                | Token::Kw("fin")
                | Token::Kw("rst")
                | Token::Kw("psh")
                | Token::Kw("urg")
                | Token::Kw("ece")
                | Token::Kw("cwr") => out.has_tcp_flags = true,
                Token::Kw("mss") => out.has_mss = true,
                Token::Kw("wscale") => out.has_wscale = true,
                Token::Kw("sackperm") => out.has_sack_perm = true,
                Token::Kw("tsval") => out.has_tsval = true,
                Token::Kw("tsecr") => out.has_tsecr = true,
                Token::Kw("tcpao") => out.has_tcp_ao = true,
                Token::Kw("mptcp") => out.has_mptcp = true,
                Token::Kw("sackblock") => out.has_sack_block = true,
                Token::Kw("tcpmd5") => out.has_tcp_md5 = true,
                Token::Kw("tfo") => out.has_tfo = true,
                Token::Kw("nochecksum") => out.has_no_checksum = true,
                Token::Kw("badchecksum") => out.has_bad_checksum = true,
                Token::Kw("badipchecksum") => out.has_bad_ip_checksum = true,
                Token::Transport => out.has_transport = true,
                Token::Kw("srcport") if !seen_netflow_ipfix => out.has_srcport = true,
                Token::Kw("dstport") if !seen_netflow_ipfix => out.has_dstport = true,
                Token::Kw("seq") | Token::Kw("tsn") if !seen_tacacs && !seen_eigrp => {
                    out.has_seq = true
                }
                Token::Kw("acknum") if !seen_eigrp => out.has_acknum = true,
                Token::Kw("win") => out.has_win = true,
                Token::Kw("urgent") => out.has_urgent = true,
                Token::Kw("srcmac") => out.has_srcmac = true,
                Token::Kw("dstmac") => out.has_dstmac = true,
                Token::Kw("ethertype") => out.has_ethertype = true,
                Token::Kw("vlan") => out.has_vlan = true,
                Token::Kw("qinq") => out.has_qinq = true,
                Token::Kw("mpls") => out.has_mpls = true,
                Token::Kw("fcs") => out.has_fcs = true,
                Token::Kw("badfcs") => out.has_badfcs = true,
                Token::Kw("ttl") => out.has_ttl = true,
                Token::Kw("dscp") => out.has_dscp = true,
                Token::Kw("ecn") => out.has_ecn = true,
                Token::Kw("flowlabel") => out.has_flowlabel = true,
                Token::Kw("ipid") => out.has_ipid = true,
                Token::Kw("df") => out.has_df = true,
                Token::Kw("mf") => out.has_mf = true,
                Token::Kw("fragoffset") => out.has_fragoffset = true,
                Token::Kw("routeralert") => out.has_routeralert = true,
                Token::Payload | Token::HexPayload => out.has_payload = true,
                _ => {}
            }
        }
        out
    }
}

/// Emits a complete, canonical lowercase `.frasm` program from dissected packets, topology, and per-frame comments.
pub(crate) fn emit_frasm_program(
    packets: &[DissectedPacket],
    topology: &CaptureTopology,
    comments: &[Option<String>],
) -> ReverseOutput {
    if topology.hosts.is_empty() || packets.is_empty() {
        return ReverseOutput {
            frasm: String::from("compile {\n}\n"),
            packet_count: packets.len(),
            host_count: topology.hosts.len(),
            warnings: Vec::new(),
        };
    }

    let mut frasm = String::new();
    for host in &topology.hosts {
        let _ = writeln!(frasm, "{}", format_host_line(host));
    }
    frasm.push('\n');
    frasm.push_str("compile {\n");

    let mut endpoint_ports: HashMap<PortPairKey, EndpointPairPorts> = HashMap::new();
    let mut tcp_connections: HashMap<Canonical4Tuple, TcpStreamState> = HashMap::new();
    let mut sctp_associations: HashMap<Canonical4Tuple, SctpAssocState> = HashMap::new();
    let mut oracle_cache = OracleCache::default();
    let mut warnings: Vec<String> = Vec::new();

    for (packet_index, packet) in packets.iter().enumerate() {
        let endpoints = topology
            .frame_endpoints
            .get(packet_index)
            .cloned()
            .unwrap_or(ResolvedFrameEndpoints {
                caller_idx: 0,
                callee_idx: 0,
                dir: Direction::LeftToRight,
                emit_src_mac: None,
                emit_dst_mac: None,
            });
        let caller = &topology.hosts[endpoints.caller_idx.min(topology.hosts.len() - 1)];
        let callee = &topology.hosts[endpoints.callee_idx.min(topology.hosts.len() - 1)];
        let arrow = match endpoints.dir {
            Direction::LeftToRight => "->",
            Direction::RightToLeft => "<-",
        };

        let wait_clause = if packet_index + 1 < packets.len() {
            let next_timestamp_ns = packets[packet_index + 1].timestamp_ns;
            let delta_ns = next_timestamp_ns.saturating_sub(packet.timestamp_ns);
            quantize_wait_delta(delta_ns)
        } else {
            None
        };

        let candidate_body = build_candidate_statement_body(
            packet,
            caller,
            callee,
            &endpoints,
            wait_clause.as_deref(),
            &endpoint_ports,
            &tcp_connections,
            &sctp_associations,
        );

        let verified = verify_with_oracle_cached(
            packet,
            caller,
            callee,
            &endpoints,
            &candidate_body,
            &mut oracle_cache,
        );

        update_shadow_state_after_statement(
            packet,
            caller,
            callee,
            &endpoints,
            &verified.statement_body,
            &mut endpoint_ports,
            &mut tcp_connections,
            &mut sctp_associations,
            None,
            None,
        );

        let emitted_body = match comments
            .get(packet_index)
            .and_then(|comment_opt| comment_opt.as_deref())
            .filter(|text| !text.is_empty())
        {
            Some(comment_text) => {
                let comment_modifier = format!("comment \"{}\"", escape_frasm_string(comment_text));
                insert_before_wait(&verified.statement_body, &comment_modifier)
            }
            None => verified.statement_body,
        };

        if let Some(warning) =
            detect_unredacted_hexpayload_warning(packet_index, packet, &emitted_body)
        {
            warnings.push(warning);
        }

        let _ = writeln!(
            frasm,
            "    {} {} {} {}",
            caller.name, arrow, callee.name, emitted_body
        );
    }

    frasm.push_str("}\n");

    ReverseOutput {
        frasm,
        packet_count: packets.len(),
        host_count: topology.hosts.len(),
        warnings,
    }
}

/// Formats a single `host <name> { ... }` declaration line in canonical lowercase syntax.
fn format_host_line(host: &DiscoveredHost) -> String {
    let mut parts = Vec::new();
    if let Some(ip) = host.ip {
        parts.push(format!("ip {ip}"));
    }
    if let Some(mac) = host.mac {
        parts.push(format!("mac {}", format_mac_lower(mac)));
    }
    if parts.is_empty() {
        parts.push(String::from("mac 00:00:00:00:00:01"));
    }
    format!("host {} {{ {} }}", host.name, parts.join(" "))
}

/// Quantizes an inter-packet nanosecond delta into a `wait <u64><unit>` modifier string,
/// returning `None` when `delta_ns == 10_000_000` (`10ms` default) and preserving full `u64`
/// nanosecond precision without lossy down-scaling above `u32::MAX` (`4.29s`).
fn quantize_wait_delta(delta_ns: u64) -> Option<String> {
    if delta_ns == DEFAULT_WAIT_NS {
        return None;
    }
    if delta_ns == 0 {
        return Some(String::from("wait 0ms"));
    }

    const NS_PER_US: u64 = 1_000;
    const NS_PER_MS: u64 = 1_000_000;
    const NS_PER_S: u64 = 1_000_000_000;
    const NS_PER_M: u64 = 60_000_000_000;

    if delta_ns.is_multiple_of(NS_PER_M) {
        return Some(format!("wait {}m", delta_ns / NS_PER_M));
    }
    if delta_ns.is_multiple_of(NS_PER_S) {
        return Some(format!("wait {}s", delta_ns / NS_PER_S));
    }
    if delta_ns.is_multiple_of(NS_PER_MS) {
        return Some(format!("wait {}ms", delta_ns / NS_PER_MS));
    }
    if delta_ns.is_multiple_of(NS_PER_US) {
        return Some(format!("wait {}us", delta_ns / NS_PER_US));
    }
    Some(format!("wait {delta_ns}ns"))
}

/// Returns `true` when `tokens_str` selects an H.225.0 RAS operation (`grq`/`gcf`/`rrq`/`rcf`/`drq`/`dcf`).
fn is_h323_ras_tokens(tokens_str: &str) -> bool {
    crate::lexer::lex_tokens(tokens_str).any(|token| {
        matches!(
            token,
            Token::Kw("grq")
                | Token::Kw("gcf")
                | Token::Kw("rrq")
                | Token::Kw("rcf")
                | Token::Kw("drq")
                | Token::Kw("dcf")
        )
    })
}

/// Returns `true` when `tokens_str` selects an RFC 9301 LISP Control-Plane operation (UDP `4342`).
fn is_lisp_control_tokens(tokens_str: &str) -> bool {
    let mut has_data = false;
    let mut has_ctrl = false;
    for token in crate::lexer::lex_tokens(tokens_str) {
        if matches!(token, Token::Kw("data")) {
            has_data = true;
        } else if matches!(
            token,
            Token::Kw("maprequest")
                | Token::Kw("mapreply")
                | Token::Kw("mapregister")
                | Token::Kw("mapnotify")
                | Token::Kw("ecm")
        ) {
            has_ctrl = true;
        }
    }
    !has_data && has_ctrl
}

/// Returns `true` when `tokens_str` explicitly selects L2TPv3 (`v3` or `version 3`).
fn is_l2tp_v3_tokens(tokens_str: &str) -> bool {
    let mut saw_version = false;
    for token in crate::lexer::lex_tokens(tokens_str) {
        if matches!(token, Token::Kw("v3")) {
            return true;
        }
        if saw_version && matches!(token, Token::Number("3")) {
            return true;
        }
        saw_version = matches!(token, Token::Kw("version"));
    }
    false
}

/// Returns `true` when `tokens_str` selects Seamless BFD (`sbfd`, UDP port `7784`).
fn is_bfd_sbfd_tokens(tokens_str: &str) -> bool {
    crate::lexer::lex_tokens(tokens_str).any(|token| matches!(token, Token::Kw("sbfd")))
}

/// Returns `true` when `tokens_str` selects CAPWAP data tunnel frames (`data`, UDP port `5247`).
fn is_capwap_data_tokens(tokens_str: &str) -> bool {
    crate::lexer::lex_tokens(tokens_str).any(|token| matches!(token, Token::Kw("data")))
}

/// Mirrors `src/backend/mod.rs::statement_uses_tcp` using reverse token metadata.
fn shadow_uses_tcp(
    protocol: &Protocol,
    tokens_str: &str,
    transport_override: Option<TransportProto>,
) -> bool {
    if *protocol == Protocol::H323 {
        if let Some(transport) = transport_override {
            return transport == TransportProto::Tcp;
        }
        return !is_h323_ras_tokens(tokens_str);
    }
    is_tcp_protocol(protocol, transport_override)
}

/// Returns the forward compiler's Stage 1 default destination port for `protocol` and `tokens`.
fn stage1_default_dst_port(protocol: &Protocol, tokens_str: &str) -> u16 {
    let snmp_pdu = if matches!(
        protocol,
        Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3
    ) {
        let is_request_or_resp = crate::lexer::lex_tokens(tokens_str).any(|t| {
            matches!(
                t,
                Token::Kw("get")
                    | Token::Kw("getnext")
                    | Token::Kw("getbulk")
                    | Token::Kw("set")
                    | Token::Kw("response")
            )
        });
        Some(if is_request_or_resp {
            SnmpPduType::Get
        } else {
            SnmpPduType::Trap
        })
    } else {
        None
    };
    default_dst_port(protocol, snmp_pdu.as_ref())
}

/// Resolves the transport- and spec-adjusted server destination port matching
/// `resolve_and_record_ports` in `src/backend/mod.rs`.
fn effective_default_srv_port(
    protocol: &Protocol,
    tokens_str: &str,
    transport_override: Option<TransportProto>,
) -> u16 {
    let is_udp =
        transport_override == Some(TransportProto::Udp) || tokens_str.contains("transport udp");
    match (protocol, is_udp) {
        (Protocol::Profinet, true) => 34964,
        (Protocol::Ethercat, true) => 34980,
        (Protocol::Ecpri, true) => 44798,
        (Protocol::L2tp, false) if is_l2tp_v3_tokens(tokens_str) => 0,
        (Protocol::H323, true) => 1719,
        (Protocol::H323, false) if is_h323_ras_tokens(tokens_str) => 1719,
        (Protocol::Bfd, _) if is_bfd_sbfd_tokens(tokens_str) => 7784,
        (Protocol::Capwap, _) if is_capwap_data_tokens(tokens_str) => 5247,
        _ => stage1_default_dst_port(protocol, tokens_str),
    }
}

/// Returns optional `(src_port_override, dst_port_override)` produced by `build_l7_packet_payload`
/// in `src/backend/l7_dispatch.rs` or L3 builder overrides (`lisp`) in `src/backend/l2_l3_dispatch.rs`.
fn l7_builder_port_overrides(
    protocol: &Protocol,
    tokens_str: &str,
    dir: Direction,
    is_ipv6: bool,
    transport_override: Option<TransportProto>,
) -> (Option<u16>, Option<u16>) {
    match protocol {
        Protocol::Mdns => (None, Some(5353)),
        Protocol::Llmnr => (None, Some(5355)),
        Protocol::H323 => {
            let is_udp = transport_override == Some(TransportProto::Udp)
                || tokens_str.contains("transport udp");
            let dport = if is_udp || is_h323_ras_tokens(tokens_str) {
                1719
            } else {
                1720
            };
            (None, Some(dport))
        }
        Protocol::Lisp => {
            let dport = if is_lisp_control_tokens(tokens_str) {
                4342
            } else {
                4341
            };
            (None, Some(dport))
        }
        Protocol::Bfd => (
            None,
            Some(if is_bfd_sbfd_tokens(tokens_str) {
                7784
            } else {
                3784
            }),
        ),
        Protocol::Capwap => (
            None,
            Some(if is_capwap_data_tokens(tokens_str) {
                5247
            } else {
                5246
            }),
        ),
        Protocol::Dhcp => {
            let is_server_reply = crate::lexer::lex_tokens(tokens_str).any(|t| {
                matches!(
                    t,
                    Token::Kw("offer")
                        | Token::Kw("ack")
                        | Token::Kw("advertise")
                        | Token::Kw("reply")
                )
            });
            let (sport, dport) = match (is_ipv6, is_server_reply) {
                (false, false) => (68, 67),
                (false, true) => (67, 68),
                (true, false) => (546, 547),
                (true, true) => (547, 546),
            };
            (Some(sport), Some(dport))
        }
        Protocol::Ptp => {
            let is_general = crate::lexer::lex_tokens(tokens_str).any(|t| {
                matches!(
                    t,
                    Token::Kw("followup") | Token::Kw("delayresp") | Token::Kw("announce")
                )
            });
            let ptp_port = if is_general { 320 } else { 319 };
            if dir == Direction::RightToLeft {
                (Some(ptp_port), None)
            } else {
                (None, Some(ptp_port))
            }
        }
        Protocol::Radius => {
            let port = crate::lexer::lex_tokens(tokens_str)
                .find_map(|t| match t {
                    Token::Kw("accountingrequest") | Token::Kw("accountingresponse") => Some(1813),
                    Token::Kw("disconnectrequest")
                    | Token::Kw("disconnectack")
                    | Token::Kw("disconnectnak")
                    | Token::Kw("coarequest")
                    | Token::Kw("coaack")
                    | Token::Kw("coanak") => Some(3799),
                    _ => None,
                })
                .unwrap_or(1812);
            (None, Some(port))
        }
        Protocol::Zabbix => {
            let is_trapper = crate::lexer::lex_tokens(tokens_str)
                .any(|t| matches!(t, Token::Kw("activechecks") | Token::Kw("senderdata")));
            (None, Some(if is_trapper { 10051 } else { 10050 }))
        }
        Protocol::Ethernetip
            if transport_override == Some(TransportProto::Udp)
                || tokens_str.contains("transport udp") =>
        {
            (None, Some(2222))
        }
        _ => (None, None),
    }
}

/// Computes the transport-scoped [`PortPairKey`] and `src_is_b` flag matching `src/backend/state.rs`.
fn canonical_port_key(
    protocol: &Protocol,
    tokens_str: &str,
    transport_override: Option<TransportProto>,
    src_idx: usize,
    dst_idx: usize,
    direction: Direction,
) -> (PortPairKey, bool) {
    let transport_class = classify_port_transport(
        protocol,
        transport_override,
        shadow_uses_tcp(protocol, tokens_str, transport_override),
    );
    let (first_host_index, second_host_index, src_is_b) =
        canonical_host_pair_idx(src_idx, dst_idx, direction);
    (
        (first_host_index, second_host_index, transport_class),
        src_is_b,
    )
}

/// Endpoint and transport context used by `predict_wire_ports` to synthesize default wire ports.
#[derive(Debug, Clone, Copy)]
struct WirePortContext<'a> {
    /// Directional arrow (`->` or `<-`) of the emitted statement.
    dir: Direction,
    /// Whether the IP header uses IPv6 (`true`) or IPv4 (`false`).
    is_ipv6: bool,
    /// Explicit or observed L4 transport override (`tcp`, `udp`, `sctp`, `dccp`, or `udplite`).
    transport_override: Option<TransportProto>,
    /// Whether source and destination endpoints refer to the same host (`src_idx == dst_idx`).
    is_loopback: bool,
    /// Whether the source host corresponds to `ep_b` in the canonical pair key.
    src_is_b: bool,
    /// Previously recorded shadow port state for this endpoint pair, if any.
    pair_ports: Option<&'a EndpointPairPorts>,
}

/// Predicts the wire `(src_port, dst_port, src_is_server)` that `execute_statement` in
/// `src/backend/mod.rs` would synthesize if `srcport` and `dstport` were omitted on this statement.
fn predict_wire_ports(
    protocol: &Protocol,
    tokens_str: &str,
    ctx: &WirePortContext<'_>,
) -> (u16, u16, bool) {
    let default_srv_port = effective_default_srv_port(protocol, tokens_str, ctx.transport_override);
    if default_srv_port == 0 {
        return (DEFAULT_SRC_PORT, 0, false);
    }

    let query = PortQuery {
        protocol,
        dir: ctx.dir,
        is_loopback: ctx.is_loopback,
        src_is_b: ctx.src_is_b,
        default_srv_port,
    };
    let (mut src_port, mut dst_port, src_is_server) = preview_pair_ports(ctx.pair_ports, &query);

    let (l7_sp, l7_dp) = l7_builder_port_overrides(
        protocol,
        tokens_str,
        ctx.dir,
        ctx.is_ipv6,
        ctx.transport_override,
    );
    apply_builder_port_overrides(
        protocol,
        src_is_server,
        (false, false),
        (l7_sp, l7_dp),
        &mut src_port,
        &mut dst_port,
    );

    // L3-over-UDP protocols in `src/backend/l2_l3_dispatch.rs` override `final_dport` (and `final_sport` for RIP/HSRP).
    match protocol {
        Protocol::Rip => {
            let dport = if ctx.is_ipv6 { 521 } else { 520 };
            src_port = dport;
            dst_port = dport;
        }
        Protocol::Hsrp => {
            let is_v2 = ctx.is_ipv6 || tokens_str.contains("version 2");
            let dport = if is_v2 { 2029 } else { 1985 };
            src_port = dport;
            dst_port = dport;
        }
        Protocol::Vxlan => dst_port = 4789,
        Protocol::Geneve => dst_port = 6081,
        Protocol::Wireguard => dst_port = 51820,
        Protocol::Ikev2 => dst_port = 500,
        _ => {}
    }

    (src_port, dst_port, src_is_server)
}

/// Returns `true` when `tokens_str` selects an SCTP `DATA` chunk (`data`).
fn is_sctp_data_tokens(tokens_str: &str) -> bool {
    crate::lexer::lex_tokens(tokens_str).any(|t| matches!(t, Token::Kw("data")))
}

/// Returns `true` when the emitted `.frasm` statement tracks stateful 4-tuple SCTP `DATA` TSNs.
fn shadow_uses_sctp(
    protocol: &Protocol,
    tokens_str: &str,
    transport_override: Option<TransportProto>,
) -> bool {
    (*protocol == Protocol::Sctp && is_sctp_data_tokens(tokens_str))
        || (!matches!(
            protocol,
            Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
        ) && (transport_override == Some(TransportProto::Sctp)
            || tokens_str.contains("transport sctp")
            || (transport_override.is_none()
                && !tokens_str.contains("transport ")
                && crate::backend::is_native_sctp(protocol))))
}

/// Returns `true` when `bytes` starts with any prefix in `prefixes` using ASCII case-insensitive comparison.
fn starts_with_any_ascii_ci(bytes: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|prefix| {
        bytes
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// Emits a non-fatal confidentiality warning when an emitted statement falls back to `hexpayload`
/// while carrying recognizable cleartext L2/L7 protocol metadata (SNI, hostnames, communities, AVPs).
fn detect_unredacted_hexpayload_warning(
    packet_index: usize,
    packet: &DissectedPacket,
    emitted_body: &str,
) -> Option<String> {
    let mut has_hex = false;
    let mut is_raw_stepdown = false;
    for (token_index, token) in crate::lexer::lex_tokens(emitted_body).enumerate() {
        if token_index == 0
            && matches!(
                token,
                Token::Kw("tcp")
                    | Token::Kw("udp")
                    | Token::Kw("sctp")
                    | Token::Kw("dccp")
                    | Token::Kw("udplite")
                    | Token::Kw("vlan")
                    | Token::Kw("qinq")
                    | Token::Kw("mpls")
            )
        {
            is_raw_stepdown = true;
        }
        if matches!(token, Token::HexPayload) {
            has_hex = true;
            break;
        }
    }
    if !has_hex {
        return None;
    }

    let l4_payload = packet.l4_payload.as_slice();
    let src_port = packet.l4.src_port.unwrap_or(0);
    let dst_port = packet.l4.dst_port.unwrap_or(0);
    let proto_hint = if !packet.has_ip_header && packet.inner_ethertype == 0x88CC {
        Some("LLDP")
    } else if l4_payload.len() >= 6
        && l4_payload[0] == 0x16
        && l4_payload[1] == 0x03
        && l4_payload[2] <= 0x04
        && l4_payload[5] == 0x01
    {
        Some("TLS ClientHello (SNI/ALPN)")
    } else if l4_payload.len() >= 14
        && l4_payload[0] == 0x16
        && l4_payload[1] == 0xFE
        && l4_payload[13] == 0x01
    {
        Some("DTLS ClientHello (SNI/ALPN)")
    } else if emitted_body.starts_with("quic initial")
        || (packet.ip_proto == Some(17)
            && l4_payload.len() >= 6
            && (l4_payload[0] & 0xC0) == 0xC0
            && matches!(
                u32::from_be_bytes([l4_payload[1], l4_payload[2], l4_payload[3], l4_payload[4]]),
                1 | 0x6b33_43cf
            ))
    {
        Some("QUIC Initial (SNI/ALPN)")
    } else if starts_with_any_ascii_ci(
        l4_payload,
        &[
            b"GET ",
            b"POST ",
            b"PUT ",
            b"DELETE ",
            b"HEAD ",
            b"OPTIONS ",
            b"PATCH ",
            b"CONNECT ",
            b"HTTP/1.",
            b"INVITE ",
            b"REGISTER ",
            b"BYE ",
            b"CANCEL ",
            b"SIP/2.0",
        ],
    ) {
        Some("HTTP/SIP header")
    } else if is_raw_stepdown
        && (matches!(src_port, 53 | 5353 | 5355) || matches!(dst_port, 53 | 5353 | 5355))
        && l4_payload.len() >= 12
    {
        Some("DNS name")
    } else if is_raw_stepdown
        && (matches!(src_port, 161 | 162) || matches!(dst_port, 161 | 162))
        && l4_payload.first() == Some(&0x30)
    {
        Some("SNMP community/OID")
    } else if is_raw_stepdown
        && (matches!(src_port, 1812 | 1813 | 3799) || matches!(dst_port, 1812 | 1813 | 3799))
        && l4_payload.len() >= 20
        && matches!(l4_payload[0], 1..=5 | 11..=13 | 40..=45)
    {
        Some("RADIUS AVP")
    } else {
        None
    }?;

    Some(format!(
        "packet {}: opaque hexpayload may contain unredacted {} metadata; inspect hex bytes before sharing",
        packet_index + 1,
        proto_hint
    ))
}

/// Builds the candidate statement body (everything after `<caller> ->|<- <callee> `) with
/// shadow-state field elision applied.
#[allow(
    clippy::too_many_arguments,
    reason = "reads packet metadata and shadow-state tables without allocating a transient context struct"
)]
fn build_candidate_statement_body(
    packet: &DissectedPacket,
    caller: &DiscoveredHost,
    callee: &DiscoveredHost,
    endpoints: &ResolvedFrameEndpoints,
    wait_clause: Option<&str>,
    endpoint_ports: &HashMap<PortPairKey, EndpointPairPorts>,
    tcp_connections: &HashMap<Canonical4Tuple, TcpStreamState>,
    sctp_associations: &HashMap<Canonical4Tuple, SctpAssocState>,
) -> String {
    let existing = ExistingTokens::scan(&packet.dissection.tokens);
    let mut prefix_parts: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    parts.push(packet.dissection.tokens.trim().to_string());

    let protocol = &packet.dissection.protocol;
    let transport_override = packet.dissection.explicit_transport.or(packet.l4.transport);
    if !existing.has_transport
        && let Some(transport) = transport_override
        && !(crate::backend::is_native_sctp(protocol) && transport == TransportProto::Sctp)
    {
        match transport {
            TransportProto::Tcp => parts.push(String::from("transport tcp")),
            TransportProto::Udp => parts.push(String::from("transport udp")),
            TransportProto::Sctp => parts.push(String::from("transport sctp")),
            TransportProto::Dccp => parts.push(String::from("transport dccp")),
            TransportProto::Udplite => parts.push(String::from("transport udplite")),
        }
    }

    let (src_host, dst_host, src_idx, dst_idx) = match endpoints.dir {
        Direction::LeftToRight => (caller, callee, endpoints.caller_idx, endpoints.callee_idx),
        Direction::RightToLeft => (callee, caller, endpoints.callee_idx, endpoints.caller_idx),
    };
    if *protocol == Protocol::Ndp
        && parts[0].starts_with("ndp neighborsolicit ")
        && let Some(IpAddr::V6(dst_v6)) = dst_host.ip
    {
        let octets = dst_v6.octets();
        let snmc = core::net::Ipv6Addr::new(
            0xff02,
            0,
            0,
            0,
            0,
            1,
            0xff00 | u16::from(octets[13]),
            u16::from_be_bytes([octets[14], octets[15]]),
        );
        if packet.dst_ip == Some(IpAddr::V6(snmc)) {
            let redundant_target = format!(" target {dst_v6}");
            if let Some(stripped) = parts[0].strip_prefix("ndp neighborsolicit")
                && let Some(rest) = stripped.strip_prefix(&redundant_target)
                && (rest.is_empty() || rest.starts_with(' '))
            {
                parts[0] = format!("ndp neighborsolicit{rest}");
            }
        }
    }
    let src_ip = src_host
        .ip
        .or(packet.src_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let dst_ip = if packet.dst_ip.is_some_and(super::topology::is_unicast_ip) {
        dst_host.ip.or(packet.dst_ip)
    } else {
        packet.dst_ip.or(dst_host.ip)
    }
    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let is_ipv6 = src_ip.is_ipv6();

    // 1. TCP flags, sequence/ack numbers, window, urgent pointer, and TCP options.
    let is_stream_tcp = shadow_uses_tcp(protocol, &packet.dissection.tokens, transport_override);
    let should_emit_tcp_flags = if *protocol == Protocol::Tcp {
        !existing.has_tcp_flags
    } else {
        is_stream_tcp
            && !existing.has_tcp_flags
            && !packet.l4.tcp_flags.is_empty()
            && !(packet.l4.tcp_flags.len() == 2
                && packet.l4.tcp_flags.contains(&TcpFlag::Psh)
                && packet.l4.tcp_flags.contains(&TcpFlag::Ack))
            && !(*protocol == Protocol::Sip
                && packet
                    .l4
                    .tcp_flags
                    .iter()
                    .any(|flag| matches!(flag, TcpFlag::Ack | TcpFlag::Rst)))
    };
    if should_emit_tcp_flags {
        for flag in &packet.l4.tcp_flags {
            let flag_name = match flag {
                TcpFlag::Syn => "syn",
                TcpFlag::Ack => "ack",
                TcpFlag::Fin => "fin",
                TcpFlag::Rst => "rst",
                TcpFlag::Psh => "psh",
                TcpFlag::Urg => "urg",
                TcpFlag::Ece => "ece",
                TcpFlag::Cwr => "cwr",
            };
            parts.push(String::from(flag_name));
        }
    }

    // 2. Port elision via transport-scoped shadow `EndpointPairPorts`.
    let (pair_key, src_is_b) = canonical_port_key(
        protocol,
        &packet.dissection.tokens,
        transport_override,
        src_idx,
        dst_idx,
        endpoints.dir,
    );
    let pair_ports = endpoint_ports.get(&pair_key);
    let port_context = WirePortContext {
        dir: endpoints.dir,
        is_ipv6,
        transport_override,
        is_loopback: src_idx == dst_idx,
        src_is_b,
        pair_ports,
    };
    let (mut pred_src_port, pred_dst_port, src_is_server) =
        predict_wire_ports(protocol, &packet.dissection.tokens, &port_context);

    let is_fresh_syn = is_stream_tcp
        && packet.l4.tcp_flags.contains(&TcpFlag::Syn)
        && !packet.l4.tcp_flags.contains(&TcpFlag::Ack);
    let tentative_dst_port = packet.l4.dst_port.unwrap_or(pred_dst_port);
    if is_fresh_syn && !src_is_server {
        let initial_key = canonical_4tuple((src_ip, pred_src_port), (dst_ip, tentative_dst_port)).0;
        if tcp_connections
            .get(&initial_key)
            .is_some_and(|stream| stream.closed)
        {
            pred_src_port = rotate_closed_client_port(
                src_ip,
                pred_src_port,
                dst_ip,
                tentative_dst_port,
                tcp_connections,
            );
        }
    }

    let effective_src_port = packet.l4.src_port.unwrap_or(pred_src_port);
    let effective_dst_port = packet.l4.dst_port.unwrap_or(pred_dst_port);

    if !existing.has_srcport
        && let Some(src_port) = packet.l4.src_port
        && src_port != pred_src_port
    {
        if matches!(protocol, Protocol::Netflow | Protocol::Ipfix) {
            prefix_parts.push(format!("srcport {src_port}"));
        } else {
            parts.push(format!("srcport {src_port}"));
        }
    }
    if !existing.has_dstport
        && let Some(dst_port) = packet.l4.dst_port
        && dst_port != pred_dst_port
    {
        if matches!(protocol, Protocol::Netflow | Protocol::Ipfix) {
            prefix_parts.push(format!("dstport {dst_port}"));
        } else {
            parts.push(format!("dstport {dst_port}"));
        }
    }

    // 3. TCP `seq`, `acknum`, `win`, `urgent`, and RFC 7323 / SACK / MD5 / TFO / AO / MPTCP options.
    if is_stream_tcp {
        let (key, is_stream_forward) =
            canonical_4tuple((src_ip, effective_src_port), (dst_ip, effective_dst_port));
        let (expected_sender_seq, expected_receiver_seq) =
            if let Some(stream) = tcp_connections.get(&key) {
                if is_fresh_syn && stream.closed {
                    (DEFAULT_TCP_ISN, DEFAULT_TCP_ISN)
                } else if is_stream_forward {
                    (stream.seq1, stream.seq2)
                } else {
                    (stream.seq2, stream.seq1)
                }
            } else {
                (DEFAULT_TCP_ISN, DEFAULT_TCP_ISN)
            };

        if !existing.has_seq
            && let Some(actual_seq) = packet.seq
            && actual_seq != expected_sender_seq
        {
            if *protocol == Protocol::Tacacs {
                prefix_parts.push(format!("seq {actual_seq}"));
            } else {
                parts.push(format!("seq {actual_seq}"));
            }
        }

        if !existing.has_acknum
            && let Some(actual_ack) = packet.ack_num
        {
            let should_set_ack = packet.l4.tcp_flags.contains(&TcpFlag::Ack)
                || (*protocol != Protocol::Tcp && packet.l4.tcp_flags.is_empty());
            let expected_ack = if should_set_ack {
                expected_receiver_seq
            } else {
                0
            };
            if actual_ack != expected_ack {
                parts.push(format!("acknum {actual_ack}"));
            }
        }

        if !existing.has_win
            && let Some(window_size) = packet.win
            && window_size != DEFAULT_TCP_WIN
        {
            parts.push(format!("win {window_size}"));
        }
        if !existing.has_urgent
            && let Some(urgent_ptr) = packet.l4.urgent
            && urgent_ptr != 0
        {
            parts.push(format!("urgent {urgent_ptr}"));
        }
        if let Some(tcp_options) = &packet.l4.tcp_options {
            if !existing.has_mss
                && let Some(mss) = tcp_options.mss
            {
                parts.push(format!("mss {mss}"));
            }
            if !existing.has_wscale
                && let Some(window_scale) = tcp_options.wscale
            {
                parts.push(format!("wscale {window_scale}"));
            }
            if !existing.has_sack_perm && tcp_options.sack_perm {
                parts.push(String::from("sackperm"));
            }
            if !existing.has_tsval
                && let Some(ts_value) = tcp_options.tsval
            {
                parts.push(format!("tsval {ts_value}"));
            }
            if !existing.has_tsecr
                && let Some(ts_echo) = tcp_options.tsecr
                && (ts_echo != 0 || tcp_options.tsval.is_none())
            {
                parts.push(format!("tsecr {ts_echo}"));
            }
            super::l4::tcp::append_sack_md5_tfo_tokens(
                &mut parts,
                tcp_options,
                existing.has_sack_block,
                existing.has_tcp_md5,
                existing.has_tfo,
            );
            super::l4::tcp::append_tcp_ao_mptcp_tokens(
                &mut parts,
                tcp_options,
                existing.has_tcp_ao,
                existing.has_mptcp,
            );
        }
    } else if transport_override == Some(TransportProto::Dccp)
        && *protocol != Protocol::Dccp
        && !existing.has_seq
        && let Some(actual_seq) = packet.seq
        && actual_seq != DEFAULT_TCP_ISN
    {
        parts.push(format!("seq {actual_seq}"));
    } else if shadow_uses_sctp(protocol, &packet.dissection.tokens, transport_override) {
        let (assoc_key, is_assoc_forward) =
            canonical_4tuple((src_ip, effective_src_port), (dst_ip, effective_dst_port));
        let association_opt = sctp_associations.get(&assoc_key);
        if *protocol == Protocol::Sctp
            && packet
                .l4
                .sctp_params
                .as_ref()
                .and_then(|params| params.vtag)
                .is_none()
            && association_opt.is_some_and(|association| association.vtag != 0)
        {
            parts.push(String::from("vtag 0"));
        }
        if !existing.has_seq
            && let Some(actual_tsn) = packet.seq
        {
            let expected_tsn = association_opt.map_or(DEFAULT_TCP_ISN, |association| {
                if is_assoc_forward {
                    association.tsn1
                } else {
                    association.tsn2
                }
            });
            if actual_tsn != expected_tsn {
                if *protocol == Protocol::Sctp {
                    parts.push(format!("tsn {actual_tsn}"));
                } else if *protocol == Protocol::Tacacs {
                    prefix_parts.push(format!("seq {actual_tsn}"));
                } else {
                    parts.push(format!("seq {actual_tsn}"));
                }
            }
        }
    }

    if packet.ip_proto == Some(17) && !existing.has_no_checksum && packet.l4.no_checksum {
        parts.push(String::from("nochecksum"));
    } else if !existing.has_bad_checksum && packet.l4.bad_checksum {
        parts.push(String::from("badchecksum"));
    }

    // 4. L2 & L3 universal modifiers (`srcmac`, `dstmac`, `vlan`, `qinq`, `mpls`, `fcs`/`badfcs`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `routeralert`).
    if !existing.has_srcmac
        && let Some(src_mac) = endpoints.emit_src_mac
    {
        parts.push(format!("srcmac {}", format_mac_lower(src_mac)));
    }
    if !existing.has_dstmac
        && let Some(dst_mac) = endpoints.emit_dst_mac
    {
        parts.push(format!("dstmac {}", format_mac_lower(dst_mac)));
    }

    if !matches!(protocol, Protocol::Vlan | Protocol::Qinq | Protocol::Mpls) {
        if !existing.has_vlan
            && let Some(vlan) = &packet.l2.vlan
        {
            parts.push(format!("vlan {}", vlan.vid));
            if let Some(pcp) = vlan.pcp
                && pcp != 0
            {
                parts.push(format!("pcp {pcp}"));
            }
            if let Some(dei) = vlan.dei
                && dei != 0
            {
                parts.push(format!("dei {dei}"));
            }
        }
        if !existing.has_qinq
            && let Some(qinq) = &packet.l2.qinq
        {
            parts.push(format!("qinq {}", qinq.outer_vid));
            if let Some(inner_vid) = qinq.inner_vid
                && inner_vid != 1
            {
                parts.push(format!("innervlan {inner_vid}"));
            }
            if let Some(pcp) = qinq.pcp
                && pcp != 0
            {
                parts.push(format!("pcp {pcp}"));
            }
            if let Some(dei) = qinq.dei
                && dei != 0
            {
                parts.push(format!("dei {dei}"));
            }
        }
        let mpls_entries: &[crate::ast::MplsSpec] = if !packet.l2.mpls_stack.is_empty() {
            &packet.l2.mpls_stack
        } else {
            packet.l2.mpls.as_slice()
        };
        if !existing.has_mpls && !mpls_entries.is_empty() {
            let total = mpls_entries.len();
            for (entry_index, mpls_entry) in mpls_entries.iter().enumerate() {
                parts.push(format!("mpls {}", mpls_entry.label));
                if let Some(exp) = mpls_entry.exp
                    && exp != 0
                {
                    parts.push(format!("exp {exp}"));
                }
                let default_bos = u8::from(entry_index + 1 == total);
                if let Some(bos) = mpls_entry.bos
                    && bos != default_bos
                {
                    parts.push(format!("bos {bos}"));
                }
                if let Some(ttl) = mpls_entry.ttl
                    && ttl != 64
                {
                    parts.push(format!("mplsttl {ttl}"));
                }
            }
        }
    } else if !packet.has_ip_header
        && !existing.has_ethertype
        && packet.inner_ethertype != 0x88B5
        && !(*protocol == Protocol::Mpls && matches!(packet.inner_ethertype, 0x8847 | 0x8848))
    {
        parts.push(format!("ethertype 0x{:04x}", packet.inner_ethertype));
    }

    if !existing.has_fcs && packet.l2.fcs {
        parts.push(String::from("fcs"));
    }
    if !existing.has_badfcs && packet.l2.bad_fcs {
        parts.push(String::from("badfcs"));
    }

    if packet.has_ip_header {
        let default_ttl = if matches!(protocol, Protocol::Ndp | Protocol::Vrrp | Protocol::Bfd)
            || (*protocol == Protocol::Arp && is_ipv6)
            || (*protocol == Protocol::Rip && is_ipv6)
        {
            255
        } else if *protocol == Protocol::Eigrp {
            2
        } else if matches!(
            protocol,
            Protocol::Igmp
                | Protocol::Mld
                | Protocol::Ospf
                | Protocol::Pim
                | Protocol::Hsrp
                | Protocol::Glbp
                | Protocol::Llmnr
                | Protocol::Babel
        ) || (*protocol == Protocol::Rip && !is_ipv6)
        {
            1
        } else {
            64
        };
        if !existing.has_ttl
            && let Some(ttl) = packet.l3.ttl
            && ttl != default_ttl
        {
            parts.push(format!("ttl {ttl}"));
        }
        if !existing.has_dscp
            && let Some(dscp) = packet.l3.dscp
            && dscp != 0
        {
            parts.push(format!("dscp {dscp}"));
        }
        if !existing.has_ecn
            && let Some(ecn) = packet.l3.ecn
            && ecn != 0
        {
            parts.push(format!("ecn {ecn}"));
        }
        if is_ipv6
            && !existing.has_flowlabel
            && let Some(flow_label) = packet.l3.flowlabel
            && flow_label != 0
        {
            parts.push(format!("flowlabel 0x{flow_label:x}"));
        }
        if !existing.has_ipid
            && let Some(ipid) = packet.l3.ipid
            && (is_ipv6 || ipid != 0)
        {
            parts.push(format!("ipid 0x{ipid:04x}"));
        }
        if !is_ipv6 && !existing.has_df && packet.l3.df {
            parts.push(String::from("df"));
        }
        if !existing.has_mf && packet.l3.mf {
            parts.push(String::from("mf"));
        }
        if !existing.has_fragoffset
            && let Some(frag_offset) = packet.l3.frag_offset
            && frag_offset != 0
        {
            parts.push(format!("fragoffset {frag_offset}"));
        }
        if !existing.has_routeralert && packet.l3.router_alert {
            parts.push(String::from("routeralert"));
        }
        if !is_ipv6 && !existing.has_bad_ip_checksum && packet.l3.bad_ip_checksum {
            parts.push(String::from("badipchecksum"));
        }
    }

    // 5. Residual payload (`payload "..."` or `hexpayload "..."`).
    if !existing.has_payload && !packet.dissection.residual_payload.is_empty() {
        let payload_modifier = format_payload_modifier(&packet.dissection.residual_payload);
        if !payload_modifier.is_empty() {
            parts.push(payload_modifier);
        }
    }

    // 6. Inter-packet wait modifier (`wait <u32><ns|us|ms|s|m>`).
    if let Some(wait_text) = wait_clause {
        parts.push(wait_text.to_string());
    }

    if prefix_parts.is_empty() {
        parts.join(" ")
    } else {
        prefix_parts.extend(parts);
        prefix_parts.join(" ")
    }
}

/// Updates the shadow `EndpointPairPorts`, `TcpStreamState`, and `SctpAssocState` tables after
/// `verified_body` is selected by the oracle, mirroring `execute_statement` in `src/backend/mod.rs`.
#[allow(
    clippy::too_many_arguments,
    reason = "updates shadow port/TCP/SCTP state tables in place mirroring execute_statement"
)]
fn update_shadow_state_after_statement(
    packet: &DissectedPacket,
    caller: &DiscoveredHost,
    callee: &DiscoveredHost,
    endpoints: &ResolvedFrameEndpoints,
    verified_body: &str,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    tcp_connections: &mut HashMap<Canonical4Tuple, TcpStreamState>,
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
    inserted_tcp: Option<&mut Option<Canonical4Tuple>>,
    inserted_sctp: Option<&mut Option<Canonical4Tuple>>,
) {
    let scanned = ExistingTokens::scan(verified_body);
    let first_token = crate::lexer::lex_tokens(verified_body).next();
    let effective_protocol = match first_token {
        Some(Token::Kw("tcp")) => Protocol::Tcp,
        Some(Token::Kw("udp")) => Protocol::Udp,
        Some(Token::Kw("sctp")) => Protocol::Sctp,
        Some(Token::Kw("dccp")) => Protocol::Dccp,
        Some(Token::Kw("udplite")) => Protocol::Udplite,
        Some(Token::Kw("vlan")) => Protocol::Vlan,
        Some(Token::Kw("qinq")) => Protocol::Qinq,
        Some(Token::Kw("mpls")) => Protocol::Mpls,
        _ => packet.dissection.protocol,
    };

    let (src_host, dst_host, src_idx, dst_idx) = match endpoints.dir {
        Direction::LeftToRight => (caller, callee, endpoints.caller_idx, endpoints.callee_idx),
        Direction::RightToLeft => (callee, caller, endpoints.callee_idx, endpoints.caller_idx),
    };
    let src_ip = src_host
        .ip
        .or(packet.src_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let dst_ip = if packet.dst_ip.is_some_and(super::topology::is_unicast_ip) {
        dst_host.ip.or(packet.dst_ip)
    } else {
        packet.dst_ip.or(dst_host.ip)
    }
    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let is_ipv6 = src_ip.is_ipv6();

    let transport_override = packet.dissection.explicit_transport.or(packet.l4.transport);
    let default_srv_port =
        effective_default_srv_port(&effective_protocol, verified_body, transport_override);

    let (mut src_port, mut dst_port, port_slot) = if default_srv_port == 0 {
        let initial_src_port = if scanned.has_srcport {
            packet.l4.src_port.unwrap_or(DEFAULT_SRC_PORT)
        } else {
            DEFAULT_SRC_PORT
        };
        let initial_dst_port = if scanned.has_dstport {
            packet.l4.dst_port.unwrap_or(0)
        } else {
            0
        };
        (initial_src_port, initial_dst_port, None)
    } else {
        let (pair_key, src_is_b) = canonical_port_key(
            &effective_protocol,
            verified_body,
            transport_override,
            src_idx,
            dst_idx,
            endpoints.dir,
        );
        let pair_ports = endpoint_ports.entry(pair_key).or_default();

        let explicit_src_port = if scanned.has_srcport {
            packet.l4.src_port
        } else {
            None
        };
        let explicit_dst_port = if scanned.has_dstport {
            packet.l4.dst_port
        } else {
            None
        };
        let query = PortQuery {
            protocol: &effective_protocol,
            dir: endpoints.dir,
            is_loopback: src_idx == dst_idx,
            src_is_b,
            default_srv_port,
        };
        let (resolved_src_port, resolved_dst_port, src_is_server) =
            resolve_and_update_pair_ports(pair_ports, &query, explicit_src_port, explicit_dst_port);

        (
            resolved_src_port,
            resolved_dst_port,
            Some((pair_key, src_is_b, src_is_server)),
        )
    };

    let src_is_server = port_slot
        .as_ref()
        .is_some_and(|(_, _, is_server)| *is_server);
    let (l7_src_port, l7_dst_port) = l7_builder_port_overrides(
        &effective_protocol,
        verified_body,
        endpoints.dir,
        is_ipv6,
        transport_override,
    );
    apply_builder_port_overrides(
        &effective_protocol,
        src_is_server,
        (scanned.has_srcport, scanned.has_dstport),
        (l7_src_port, l7_dst_port),
        &mut src_port,
        &mut dst_port,
    );
    if l7_src_port.is_some() || l7_dst_port.is_some() {
        writeback_port_slot(endpoint_ports, port_slot.as_ref(), src_port, dst_port);
    }

    if shadow_uses_tcp(&effective_protocol, verified_body, transport_override) {
        let is_fresh_syn = packet.l4.tcp_flags.contains(&TcpFlag::Syn)
            && !packet.l4.tcp_flags.contains(&TcpFlag::Ack);
        let initial_key = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
        if is_fresh_syn
            && tcp_connections
                .get(&initial_key)
                .is_some_and(|stream| stream.closed)
        {
            if !scanned.has_srcport && !src_is_server {
                src_port =
                    rotate_closed_client_port(src_ip, src_port, dst_ip, dst_port, tcp_connections);
                writeback_port_slot(endpoint_ports, port_slot.as_ref(), src_port, dst_port);
            } else if let Some(existing_stream) = tcp_connections.get_mut(&initial_key) {
                existing_stream.seq1 = DEFAULT_TCP_ISN;
                existing_stream.seq2 = DEFAULT_TCP_ISN;
                existing_stream.sent1 = false;
                existing_stream.sent2 = false;
                existing_stream.closed = false;
            }
        }

        let (key, is_stream_forward) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));
        let is_new = !tcp_connections.contains_key(&key);
        let stream = tcp_connections.entry(key).or_insert(TcpStreamState {
            seq1: DEFAULT_TCP_ISN,
            seq2: DEFAULT_TCP_ISN,
            sent1: false,
            sent2: false,
            closed: false,
        });
        if is_new && let Some(slot) = inserted_tcp {
            *slot = Some(key);
        }
        let (sender_seq, sender_sent) = if is_stream_forward {
            (&mut stream.seq1, &mut stream.sent1)
        } else {
            (&mut stream.seq2, &mut stream.sent2)
        };

        let seq_val = if scanned.has_seq {
            packet.seq.unwrap_or(*sender_seq)
        } else {
            *sender_seq
        };

        let mut advance = packet.l4_payload.len() as u32;
        if effective_protocol == Protocol::Tcp || scanned.has_tcp_flags {
            if packet.l4.tcp_flags.contains(&TcpFlag::Syn) {
                advance += 1;
            }
            if packet.l4.tcp_flags.contains(&TcpFlag::Fin) {
                advance += 1;
            }
        }
        let candidate_next = seq_val.wrapping_add(advance);
        if !*sender_sent {
            *sender_seq = candidate_next;
            *sender_sent = true;
        } else {
            *sender_seq = modular_seq_max(*sender_seq, candidate_next);
        }
        if packet.l4.tcp_flags.contains(&TcpFlag::Fin)
            || packet.l4.tcp_flags.contains(&TcpFlag::Rst)
        {
            stream.closed = true;
        }
    } else if shadow_uses_sctp(&effective_protocol, verified_body, transport_override) {
        let default_vtag = if effective_protocol == Protocol::Sctp {
            0
        } else {
            0x1234_5678
        };
        let (assoc_key, is_assoc_forward) =
            canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));
        let is_new = !sctp_associations.contains_key(&assoc_key);
        let association = sctp_associations
            .entry(assoc_key)
            .or_insert(SctpAssocState {
                vtag: default_vtag,
                tsn1: DEFAULT_TCP_ISN,
                tsn2: DEFAULT_TCP_ISN,
                sent1: false,
                sent2: false,
            });
        if is_new && let Some(slot) = inserted_sctp {
            *slot = Some(assoc_key);
        }
        if let Some(vtag) = packet
            .l4
            .sctp_params
            .as_ref()
            .and_then(|params| params.vtag)
        {
            association.vtag = vtag;
        } else if verified_body.contains("vtag 0") {
            association.vtag = 0;
        }
        let (sender_tsn, sender_sent) = if is_assoc_forward {
            (&mut association.tsn1, &mut association.sent1)
        } else {
            (&mut association.tsn2, &mut association.sent2)
        };
        let tsn_val = if scanned.has_seq {
            packet.seq.unwrap_or(*sender_tsn)
        } else {
            *sender_tsn
        };
        let next_tsn = tsn_val.wrapping_add(1);
        if !*sender_sent {
            *sender_tsn = next_tsn;
            *sender_sent = true;
        } else {
            *sender_tsn = modular_seq_max(*sender_tsn, next_tsn);
        }
    }
}
