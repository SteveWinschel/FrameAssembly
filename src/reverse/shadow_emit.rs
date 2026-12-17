//! Shadow-state elision and canonical `.frasm` program emitter for the reverse decompiler.
//!
//! This module implements Stage 5 of the FrameAssembly reverse decompilation pipeline
//! ([`emit_fasm_program`]). It emits discovered `host<N>` declarations followed by a single
//! `compile { ... }` block containing chronological inline directional frame statements. While
//! emitting statements, it maintains a shadow copy of the forward compiler's shared
//! [`EndpointPairPorts`] table and canonical 4-tuple [`TcpStreamState`] machine from
//! [`crate::backend::state`] so redundant default fields (`srcport`, `dstport`, `seq`, `acknum`,
//! `ttl`, `win`, and default `10ms` `wait` intervals) are elided cleanly.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};
use std::collections::HashMap;

use logos::Logos;

use crate::ast::{Direction, Protocol, SnmpPduType, TcpFlag, TransportProto};
use crate::backend::is_tcp_protocol;
use crate::backend::state::{
    Canonical4Tuple, DEFAULT_SRC_PORT, EndpointPairPorts, PortPairKey, PortQuery, SctpAssocState,
    TcpStreamState, apply_builder_port_overrides, canonical_4tuple, canonical_host_pair_idx,
    classify_port_transport, default_dst_port, modular_seq_max, preview_pair_ports,
    resolve_and_update_pair_ports, rotate_closed_client_port, writeback_port_slot,
};
use crate::lexer::Token;

use super::oracle::{OracleCache, insert_before_wait, verify_with_oracle_cached};
use super::topology::{CaptureTopology, DiscoveredHost, ResolvedFrameEndpoints};
use super::{
    DissectedPacket, ReverseOutput, escape_fasm_string, format_mac_lower, format_payload_modifier,
};

/// Default inter-packet wait interval (`10ms` in nanoseconds) used by the forward compiler.
const DEFAULT_WAIT_NS: u64 = 10_000_000;

/// Default TCP initial sequence number (`1000`) used by the forward compiler.
const DEFAULT_TCP_ISN: u32 = 1000;

/// Default TCP window size (`64240`) used by the forward compiler.
const DEFAULT_TCP_WIN: u16 = 64240;

/// Tracks which universal modifier tokens are already present inside `pkt.dissection.tokens`.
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
        for tok in Token::lexer(tokens_str).flatten() {
            match tok {
                Token::Netflow | Token::Ipfix => seen_netflow_ipfix = true,
                Token::Tacacs => seen_tacacs = true,
                Token::Eigrp => seen_eigrp = true,
                Token::Srt | Token::Zep => seen_srt_or_zep = true,
                Token::Ack if seen_eigrp || seen_srt_or_zep => {}
                Token::Syn
                | Token::Ack
                | Token::Fin
                | Token::Rst
                | Token::Psh
                | Token::Urg
                | Token::Ece
                | Token::Cwr => out.has_tcp_flags = true,
                Token::Mss => out.has_mss = true,
                Token::Wscale => out.has_wscale = true,
                Token::SackPerm => out.has_sack_perm = true,
                Token::Tsval => out.has_tsval = true,
                Token::Tsecr => out.has_tsecr = true,
                Token::TcpAo => out.has_tcp_ao = true,
                Token::Mptcp => out.has_mptcp = true,
                Token::SackBlock => out.has_sack_block = true,
                Token::TcpMd5 => out.has_tcp_md5 = true,
                Token::Tfo => out.has_tfo = true,
                Token::NoChecksum => out.has_no_checksum = true,
                Token::BadChecksum => out.has_bad_checksum = true,
                Token::BadIpChecksum => out.has_bad_ip_checksum = true,
                Token::Transport => out.has_transport = true,
                Token::SrcPort if !seen_netflow_ipfix => out.has_srcport = true,
                Token::DstPort if !seen_netflow_ipfix => out.has_dstport = true,
                Token::Seq | Token::Tsn if !seen_tacacs && !seen_eigrp => out.has_seq = true,
                Token::AckNum if !seen_eigrp => out.has_acknum = true,
                Token::Win => out.has_win = true,
                Token::Urgent => out.has_urgent = true,
                Token::SrcMac => out.has_srcmac = true,
                Token::DstMac => out.has_dstmac = true,
                Token::EtherType => out.has_ethertype = true,
                Token::Vlan => out.has_vlan = true,
                Token::Qinq => out.has_qinq = true,
                Token::Mpls => out.has_mpls = true,
                Token::Fcs => out.has_fcs = true,
                Token::BadFcs => out.has_badfcs = true,
                Token::Ttl => out.has_ttl = true,
                Token::Dscp => out.has_dscp = true,
                Token::Ecn => out.has_ecn = true,
                Token::FlowLabel => out.has_flowlabel = true,
                Token::IpId => out.has_ipid = true,
                Token::Df => out.has_df = true,
                Token::Mf => out.has_mf = true,
                Token::FragOffset => out.has_fragoffset = true,
                Token::RouterAlert => out.has_routeralert = true,
                Token::Payload | Token::HexPayload => out.has_payload = true,
                _ => {}
            }
        }
        out
    }
}

/// Emits a complete, canonical lowercase `.frasm` program from dissected packets, topology, and per-frame comments.
pub(crate) fn emit_fasm_program(
    packets: &[DissectedPacket],
    topo: &CaptureTopology,
    comments: &[Option<String>],
) -> ReverseOutput {
    if topo.hosts.is_empty() || packets.is_empty() {
        return ReverseOutput {
            fasm: String::from("compile {\n}\n"),
            packet_count: packets.len(),
            host_count: topo.hosts.len(),
            warnings: Vec::new(),
        };
    }

    let mut fasm = String::new();
    for host in &topo.hosts {
        let _ = writeln!(fasm, "{}", format_host_line(host));
    }
    fasm.push('\n');
    fasm.push_str("compile {\n");

    let mut endpoint_ports: HashMap<PortPairKey, EndpointPairPorts> = HashMap::new();
    let mut tcp_connections: HashMap<Canonical4Tuple, TcpStreamState> = HashMap::new();
    let mut sctp_associations: HashMap<Canonical4Tuple, SctpAssocState> = HashMap::new();
    let mut oracle_cache = OracleCache::default();
    let mut warnings: Vec<String> = Vec::new();

    for (idx, pkt) in packets.iter().enumerate() {
        let ep = topo
            .frame_endpoints
            .get(idx)
            .cloned()
            .unwrap_or(ResolvedFrameEndpoints {
                caller_idx: 0,
                callee_idx: 0,
                dir: Direction::LeftToRight,
                emit_src_mac: None,
                emit_dst_mac: None,
            });
        let caller = &topo.hosts[ep.caller_idx.min(topo.hosts.len() - 1)];
        let callee = &topo.hosts[ep.callee_idx.min(topo.hosts.len() - 1)];
        let arrow = match ep.dir {
            Direction::LeftToRight => "->",
            Direction::RightToLeft => "<-",
        };

        let wait_opt = if idx + 1 < packets.len() {
            let next_ts = packets[idx + 1].timestamp_ns;
            let delta_ns = next_ts.saturating_sub(pkt.timestamp_ns);
            quantize_wait_delta(delta_ns)
        } else {
            None
        };

        let candidate_body = build_candidate_statement_body(
            pkt,
            caller,
            callee,
            &ep,
            wait_opt.as_deref(),
            &endpoint_ports,
            &tcp_connections,
            &sctp_associations,
        );

        let verified = verify_with_oracle_cached(
            pkt,
            caller,
            callee,
            &ep,
            &candidate_body,
            &mut oracle_cache,
        );

        update_shadow_state_after_statement(
            pkt,
            caller,
            callee,
            &ep,
            &verified.statement_body,
            &mut endpoint_ports,
            &mut tcp_connections,
            &mut sctp_associations,
        );

        let emitted_body = match comments
            .get(idx)
            .and_then(|c| c.as_deref())
            .filter(|s| !s.is_empty())
        {
            Some(comment_text) => {
                let comment_mod = format!("comment \"{}\"", escape_fasm_string(comment_text));
                insert_before_wait(&verified.statement_body, &comment_mod)
            }
            None => verified.statement_body,
        };

        if let Some(warn) = detect_unredacted_hexpayload_warning(idx, pkt, &emitted_body) {
            warnings.push(warn);
        }

        let _ = writeln!(
            fasm,
            "    {} {} {} {}",
            caller.name, arrow, callee.name, emitted_body
        );
    }

    fasm.push_str("}\n");

    ReverseOutput {
        fasm,
        packet_count: packets.len(),
        host_count: topo.hosts.len(),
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

/// Quantizes an inter-packet nanosecond delta into a `wait <u32><unit>` modifier string,
/// returning `None` when `delta_ns == 10_000_000` (`10ms` default).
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
    let max_u32 = u32::MAX as u64;

    if delta_ns.is_multiple_of(NS_PER_M) && delta_ns / NS_PER_M <= max_u32 {
        return Some(format!("wait {}m", delta_ns / NS_PER_M));
    }
    if delta_ns.is_multiple_of(NS_PER_S) && delta_ns / NS_PER_S <= max_u32 {
        return Some(format!("wait {}s", delta_ns / NS_PER_S));
    }
    if delta_ns.is_multiple_of(NS_PER_MS) && delta_ns / NS_PER_MS <= max_u32 {
        return Some(format!("wait {}ms", delta_ns / NS_PER_MS));
    }
    if delta_ns.is_multiple_of(NS_PER_US) && delta_ns / NS_PER_US <= max_u32 {
        return Some(format!("wait {}us", delta_ns / NS_PER_US));
    }
    if delta_ns <= max_u32 {
        return Some(format!("wait {delta_ns}ns"));
    }

    // Scaling fallback when `delta_ns > u32::MAX` and not an exact unit multiple.
    if delta_ns / NS_PER_US <= max_u32 {
        Some(format!("wait {}us", delta_ns / NS_PER_US))
    } else if delta_ns / NS_PER_MS <= max_u32 {
        Some(format!("wait {}ms", delta_ns / NS_PER_MS))
    } else if delta_ns / NS_PER_S <= max_u32 {
        Some(format!("wait {}s", delta_ns / NS_PER_S))
    } else {
        Some(format!("wait {}m", (delta_ns / NS_PER_M).min(max_u32)))
    }
}

/// Returns `true` when `tokens_str` selects an H.225.0 RAS operation (`grq`/`gcf`/`rrq`/`rcf`/`drq`/`dcf`).
fn is_h323_ras_tokens(tokens_str: &str) -> bool {
    Token::lexer(tokens_str).flatten().any(|t| {
        matches!(
            t,
            Token::Grq | Token::Gcf | Token::Rrq | Token::Rcf | Token::Drq | Token::Dcf
        )
    })
}

/// Returns `true` when `tokens_str` selects an RFC 9301 LISP Control-Plane operation (UDP `4342`).
fn is_lisp_control_tokens(tokens_str: &str) -> bool {
    let mut has_data = false;
    let mut has_ctrl = false;
    for t in Token::lexer(tokens_str).flatten() {
        if matches!(t, Token::Data) {
            has_data = true;
        } else if matches!(
            t,
            Token::MapRequest
                | Token::MapReply
                | Token::MapRegister
                | Token::MapNotify
                | Token::Ecm
        ) {
            has_ctrl = true;
        }
    }
    !has_data && has_ctrl
}

/// Returns `true` when `tokens_str` explicitly selects L2TPv3 (`v3` or `version 3`).
fn is_l2tp_v3_tokens(tokens_str: &str) -> bool {
    let mut saw_version = false;
    for t in Token::lexer(tokens_str).flatten() {
        if matches!(t, Token::V3) {
            return true;
        }
        if saw_version && matches!(t, Token::Number("3")) {
            return true;
        }
        saw_version = matches!(t, Token::Version);
    }
    false
}

/// Returns `true` when `tokens_str` selects Seamless BFD (`sbfd`, UDP port `7784`).
fn is_bfd_sbfd_tokens(tokens_str: &str) -> bool {
    Token::lexer(tokens_str)
        .flatten()
        .any(|t| matches!(t, Token::Sbfd))
}

/// Returns `true` when `tokens_str` selects CAPWAP data tunnel frames (`data`, UDP port `5247`).
fn is_capwap_data_tokens(tokens_str: &str) -> bool {
    Token::lexer(tokens_str)
        .flatten()
        .any(|t| matches!(t, Token::Data))
}

/// Mirrors `src/backend/mod.rs::statement_uses_tcp` using reverse token metadata.
fn shadow_uses_tcp(
    protocol: &Protocol,
    tokens_str: &str,
    transport_override: Option<TransportProto>,
) -> bool {
    if *protocol == Protocol::H323 {
        if let Some(tr) = transport_override {
            return tr == TransportProto::Tcp;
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
        let is_request_or_resp = Token::lexer(tokens_str).flatten().any(|t| {
            matches!(
                t,
                Token::Get | Token::GetNext | Token::GetBulk | Token::Set | Token::Response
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
    let is_udp = transport_override == Some(TransportProto::Udp)
        || tokens_str.contains("transport udp");
    match (protocol, is_udp) {
        (Protocol::Profinet, true) => 34964,
        (Protocol::Ethercat, true) => 34980,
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
            let is_server_reply = Token::lexer(tokens_str)
                .flatten()
                .any(|t| matches!(t, Token::Offer | Token::Ack | Token::Advertise | Token::Reply));
            let (sport, dport) = match (is_ipv6, is_server_reply) {
                (false, false) => (68, 67),
                (false, true) => (67, 68),
                (true, false) => (546, 547),
                (true, true) => (547, 546),
            };
            (Some(sport), Some(dport))
        }
        Protocol::Ptp => {
            let is_general = Token::lexer(tokens_str).flatten().any(|t| {
                matches!(
                    t,
                    Token::FollowUp | Token::DelayResp | Token::Announce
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
            let port = Token::lexer(tokens_str)
                .flatten()
                .find_map(|t| match t {
                    Token::AccountingRequest | Token::AccountingResponse => Some(1813),
                    Token::DisconnectRequest
                    | Token::DisconnectAck
                    | Token::DisconnectNak
                    | Token::CoaRequest
                    | Token::CoaAck
                    | Token::CoaNak => Some(3799),
                    _ => None,
                })
                .unwrap_or(1812);
            (None, Some(port))
        }
        Protocol::Zabbix => {
            let is_trapper = Token::lexer(tokens_str)
                .flatten()
                .any(|t| matches!(t, Token::ActiveChecks | Token::SenderData));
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
    dir: Direction,
) -> (PortPairKey, bool) {
    let transport_class = classify_port_transport(
        protocol,
        transport_override,
        shadow_uses_tcp(protocol, tokens_str, transport_override),
    );
    let (ep_a, ep_b, src_is_b) = canonical_host_pair_idx(src_idx, dst_idx, dir);
    ((ep_a, ep_b, transport_class), src_is_b)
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
    let default_srv_port =
        effective_default_srv_port(protocol, tokens_str, ctx.transport_override);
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
    Token::lexer(tokens_str)
        .flatten()
        .any(|t| matches!(t, Token::Data))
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

/// Returns `true` when `buf` starts with any prefix in `prefixes` using ASCII case-insensitive comparison.
fn starts_with_any_ascii_ci(buf: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|pfx| {
        buf.get(..pfx.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(pfx))
    })
}

/// Emits a non-fatal confidentiality warning when an emitted statement falls back to `hexpayload`
/// while carrying recognizable cleartext L2/L7 protocol metadata (SNI, hostnames, communities, AVPs).
fn detect_unredacted_hexpayload_warning(
    idx: usize,
    pkt: &DissectedPacket,
    emitted_body: &str,
) -> Option<String> {
    let mut has_hex = false;
    let mut is_raw_stepdown = false;
    for (ti, tok) in Token::lexer(emitted_body).flatten().enumerate() {
        if ti == 0
            && matches!(
                tok,
                Token::Tcp
                    | Token::Udp
                    | Token::Sctp
                    | Token::Dccp
                    | Token::Udplite
                    | Token::Vlan
                    | Token::Qinq
                    | Token::Mpls
            )
        {
            is_raw_stepdown = true;
        }
        if matches!(tok, Token::HexPayload) {
            has_hex = true;
            break;
        }
    }
    if !has_hex {
        return None;
    }

    let l4 = pkt.l4_payload.as_slice();
    let sp = pkt.l4.src_port.unwrap_or(0);
    let dp = pkt.l4.dst_port.unwrap_or(0);
    let proto_hint = if !pkt.has_ip_header && pkt.inner_ethertype == 0x88CC {
        Some("LLDP")
    } else if l4.len() >= 6 && l4[0] == 0x16 && l4[1] == 0x03 && l4[2] <= 0x04 && l4[5] == 0x01 {
        Some("TLS ClientHello (SNI/ALPN)")
    } else if l4.len() >= 14 && l4[0] == 0x16 && l4[1] == 0xFE && l4[13] == 0x01 {
        Some("DTLS ClientHello (SNI/ALPN)")
    } else if emitted_body.starts_with("quic initial")
        || (pkt.ip_proto == Some(17)
            && l4.len() >= 6
            && (l4[0] & 0xC0) == 0xC0
            && matches!(
                u32::from_be_bytes([l4[1], l4[2], l4[3], l4[4]]),
                1 | 0x6b33_43cf
            ))
    {
        Some("QUIC Initial (SNI/ALPN)")
    } else if starts_with_any_ascii_ci(
        l4,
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
        && (matches!(sp, 53 | 5353 | 5355) || matches!(dp, 53 | 5353 | 5355))
        && l4.len() >= 12
    {
        Some("DNS name")
    } else if is_raw_stepdown
        && (matches!(sp, 161 | 162) || matches!(dp, 161 | 162))
        && l4.first() == Some(&0x30)
    {
        Some("SNMP community/OID")
    } else if is_raw_stepdown
        && (matches!(sp, 1812 | 1813 | 3799) || matches!(dp, 1812 | 1813 | 3799))
        && l4.len() >= 20
        && matches!(l4[0], 1..=5 | 11..=13 | 40..=45)
    {
        Some("RADIUS AVP")
    } else {
        None
    }?;

    Some(format!(
        "packet {}: opaque hexpayload may contain unredacted {} metadata; inspect hex bytes before sharing",
        idx + 1,
        proto_hint
    ))
}

/// Builds the candidate statement body (everything after `<caller> ->|<- <callee> `) with
/// shadow-state field elision applied.
#[allow(clippy::too_many_arguments)]
fn build_candidate_statement_body(
    pkt: &DissectedPacket,
    caller: &DiscoveredHost,
    callee: &DiscoveredHost,
    ep: &ResolvedFrameEndpoints,
    wait_opt: Option<&str>,
    endpoint_ports: &HashMap<PortPairKey, EndpointPairPorts>,
    tcp_connections: &HashMap<Canonical4Tuple, TcpStreamState>,
    sctp_associations: &HashMap<Canonical4Tuple, SctpAssocState>,
) -> String {
    let existing = ExistingTokens::scan(&pkt.dissection.tokens);
    let mut prefix_parts: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    parts.push(pkt.dissection.tokens.trim().to_string());

    let protocol = &pkt.dissection.protocol;
    let transport_override = pkt.dissection.explicit_transport.or(pkt.l4.transport);
    if !existing.has_transport
        && let Some(tp) = transport_override
        && !(crate::backend::is_native_sctp(protocol) && tp == TransportProto::Sctp)
    {
        match tp {
            TransportProto::Tcp => parts.push(String::from("transport tcp")),
            TransportProto::Udp => parts.push(String::from("transport udp")),
            TransportProto::Sctp => parts.push(String::from("transport sctp")),
            TransportProto::Dccp => parts.push(String::from("transport dccp")),
            TransportProto::Udplite => parts.push(String::from("transport udplite")),
        }
    }

    let (src_host, dst_host, src_idx, dst_idx) = match ep.dir {
        Direction::LeftToRight => (caller, callee, ep.caller_idx, ep.callee_idx),
        Direction::RightToLeft => (callee, caller, ep.callee_idx, ep.caller_idx),
    };
    if *protocol == Protocol::Ndp
        && parts[0].starts_with("ndp neighborsolicit ")
        && let Some(IpAddr::V6(dst_v6)) = dst_host.ip
    {
        let oct = dst_v6.octets();
        let snmc = core::net::Ipv6Addr::new(
            0xff02,
            0,
            0,
            0,
            0,
            1,
            0xff00 | u16::from(oct[13]),
            u16::from_be_bytes([oct[14], oct[15]]),
        );
        if pkt.dst_ip == Some(IpAddr::V6(snmc)) {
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
        .or(pkt.src_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let dst_ip = if pkt.dst_ip.is_some_and(super::topology::is_unicast_ip) {
        dst_host.ip.or(pkt.dst_ip)
    } else {
        pkt.dst_ip.or(dst_host.ip)
    }
    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let is_ipv6 = src_ip.is_ipv6();

    // 1. TCP flags, sequence/ack numbers, window, urgent pointer, and TCP options.
    let is_stream_tcp = shadow_uses_tcp(protocol, &pkt.dissection.tokens, transport_override);
    let should_emit_tcp_flags = if *protocol == Protocol::Tcp {
        !existing.has_tcp_flags
    } else {
        is_stream_tcp
            && !existing.has_tcp_flags
            && !pkt.l4.tcp_flags.is_empty()
            && !(pkt.l4.tcp_flags.len() == 2
                && pkt.l4.tcp_flags.contains(&TcpFlag::Psh)
                && pkt.l4.tcp_flags.contains(&TcpFlag::Ack))
            && !(*protocol == Protocol::Sip
                && pkt
                    .l4
                    .tcp_flags
                    .iter()
                    .any(|f| matches!(f, TcpFlag::Ack | TcpFlag::Rst)))
    };
    if should_emit_tcp_flags {
        for flag in &pkt.l4.tcp_flags {
            let f_str = match flag {
                TcpFlag::Syn => "syn",
                TcpFlag::Ack => "ack",
                TcpFlag::Fin => "fin",
                TcpFlag::Rst => "rst",
                TcpFlag::Psh => "psh",
                TcpFlag::Urg => "urg",
                TcpFlag::Ece => "ece",
                TcpFlag::Cwr => "cwr",
            };
            parts.push(String::from(f_str));
        }
    }

    // 2. Port elision via transport-scoped shadow `EndpointPairPorts`.
    let (pair_key, src_is_b) = canonical_port_key(
        protocol,
        &pkt.dissection.tokens,
        transport_override,
        src_idx,
        dst_idx,
        ep.dir,
    );
    let pair_ports = endpoint_ports.get(&pair_key);
    let port_ctx = WirePortContext {
        dir: ep.dir,
        is_ipv6,
        transport_override,
        is_loopback: src_idx == dst_idx,
        src_is_b,
        pair_ports,
    };
    let (mut pred_src_port, pred_dst_port, src_is_server) =
        predict_wire_ports(protocol, &pkt.dissection.tokens, &port_ctx);

    let is_fresh_syn = is_stream_tcp
        && pkt.l4.tcp_flags.contains(&TcpFlag::Syn)
        && !pkt.l4.tcp_flags.contains(&TcpFlag::Ack);
    let tentative_dst_port = pkt.l4.dst_port.unwrap_or(pred_dst_port);
    if is_fresh_syn && !src_is_server {
        let initial_key = canonical_4tuple((src_ip, pred_src_port), (dst_ip, tentative_dst_port)).0;
        if tcp_connections.get(&initial_key).is_some_and(|s| s.closed) {
            pred_src_port = rotate_closed_client_port(
                src_ip,
                pred_src_port,
                dst_ip,
                tentative_dst_port,
                tcp_connections,
            );
        }
    }

    let effective_src_port = pkt.l4.src_port.unwrap_or(pred_src_port);
    let effective_dst_port = pkt.l4.dst_port.unwrap_or(pred_dst_port);

    if !existing.has_srcport
        && let Some(sp) = pkt.l4.src_port
        && sp != pred_src_port
    {
        if matches!(protocol, Protocol::Netflow | Protocol::Ipfix) {
            prefix_parts.push(format!("srcport {sp}"));
        } else {
            parts.push(format!("srcport {sp}"));
        }
    }
    if !existing.has_dstport
        && let Some(dp) = pkt.l4.dst_port
        && dp != pred_dst_port
    {
        if matches!(protocol, Protocol::Netflow | Protocol::Ipfix) {
            prefix_parts.push(format!("dstport {dp}"));
        } else {
            parts.push(format!("dstport {dp}"));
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
            && let Some(actual_seq) = pkt.seq
            && actual_seq != expected_sender_seq
        {
            if *protocol == Protocol::Tacacs {
                prefix_parts.push(format!("seq {actual_seq}"));
            } else {
                parts.push(format!("seq {actual_seq}"));
            }
        }

        if !existing.has_acknum
            && let Some(actual_ack) = pkt.ack_num
        {
            let should_set_ack = pkt.l4.tcp_flags.contains(&TcpFlag::Ack)
                || (*protocol != Protocol::Tcp && pkt.l4.tcp_flags.is_empty());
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
            && let Some(w) = pkt.win
            && w != DEFAULT_TCP_WIN
        {
            parts.push(format!("win {w}"));
        }
        if !existing.has_urgent
            && let Some(u) = pkt.l4.urgent
            && u != 0
        {
            parts.push(format!("urgent {u}"));
        }
        if let Some(opts) = &pkt.l4.tcp_options {
            if !existing.has_mss
                && let Some(mss) = opts.mss
            {
                parts.push(format!("mss {mss}"));
            }
            if !existing.has_wscale
                && let Some(ws) = opts.wscale
            {
                parts.push(format!("wscale {ws}"));
            }
            if !existing.has_sack_perm && opts.sack_perm {
                parts.push(String::from("sackperm"));
            }
            if !existing.has_tsval
                && let Some(tsv) = opts.tsval
            {
                parts.push(format!("tsval {tsv}"));
            }
            if !existing.has_tsecr
                && let Some(tse) = opts.tsecr
                && (tse != 0 || opts.tsval.is_none())
            {
                parts.push(format!("tsecr {tse}"));
            }
            super::l4::tcp::append_sack_md5_tfo_tokens(
                &mut parts,
                opts,
                existing.has_sack_block,
                existing.has_tcp_md5,
                existing.has_tfo,
            );
            super::l4::tcp::append_tcp_ao_mptcp_tokens(
                &mut parts,
                opts,
                existing.has_tcp_ao,
                existing.has_mptcp,
            );
        }
    } else if transport_override == Some(TransportProto::Dccp)
        && *protocol != Protocol::Dccp
        && !existing.has_seq
        && let Some(actual_seq) = pkt.seq
        && actual_seq != DEFAULT_TCP_ISN
    {
        parts.push(format!("seq {actual_seq}"));
    } else if shadow_uses_sctp(protocol, &pkt.dissection.tokens, transport_override) {
        let (assoc_key, is_assoc_forward) =
            canonical_4tuple((src_ip, effective_src_port), (dst_ip, effective_dst_port));
        let assoc_opt = sctp_associations.get(&assoc_key);
        if *protocol == Protocol::Sctp
            && pkt.l4.sctp_params.as_ref().and_then(|p| p.vtag).is_none()
            && assoc_opt.is_some_and(|a| a.vtag != 0)
        {
            parts.push(String::from("vtag 0"));
        }
        if !existing.has_seq
            && let Some(actual_tsn) = pkt.seq
        {
            let expected_tsn = assoc_opt.map_or(DEFAULT_TCP_ISN, |assoc| {
                if is_assoc_forward {
                    assoc.tsn1
                } else {
                    assoc.tsn2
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

    if pkt.ip_proto == Some(17) && !existing.has_no_checksum && pkt.l4.no_checksum {
        parts.push(String::from("nochecksum"));
    } else if !existing.has_bad_checksum && pkt.l4.bad_checksum {
        parts.push(String::from("badchecksum"));
    }

    // 4. L2 & L3 universal modifiers (`srcmac`, `dstmac`, `vlan`, `qinq`, `mpls`, `fcs`/`badfcs`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `routeralert`).
    if !existing.has_srcmac
        && let Some(sm) = ep.emit_src_mac
    {
        parts.push(format!("srcmac {}", format_mac_lower(sm)));
    }
    if !existing.has_dstmac
        && let Some(dm) = ep.emit_dst_mac
    {
        parts.push(format!("dstmac {}", format_mac_lower(dm)));
    }

    if !matches!(protocol, Protocol::Vlan | Protocol::Qinq | Protocol::Mpls) {
        if !existing.has_vlan
            && let Some(v) = &pkt.l2.vlan
        {
            parts.push(format!("vlan {}", v.vid));
            if let Some(pcp) = v.pcp
                && pcp != 0
            {
                parts.push(format!("pcp {pcp}"));
            }
            if let Some(dei) = v.dei
                && dei != 0
            {
                parts.push(format!("dei {dei}"));
            }
        }
        if !existing.has_qinq
            && let Some(q) = &pkt.l2.qinq
        {
            parts.push(format!("qinq {}", q.outer_vid));
            if let Some(iv) = q.inner_vid
                && iv != 1
            {
                parts.push(format!("innervlan {iv}"));
            }
            if let Some(pcp) = q.pcp
                && pcp != 0
            {
                parts.push(format!("pcp {pcp}"));
            }
            if let Some(dei) = q.dei
                && dei != 0
            {
                parts.push(format!("dei {dei}"));
            }
        }
        let mpls_entries: &[crate::ast::MplsSpec] = if !pkt.l2.mpls_stack.is_empty() {
            &pkt.l2.mpls_stack
        } else {
            pkt.l2.mpls.as_slice()
        };
        if !existing.has_mpls && !mpls_entries.is_empty() {
            let total = mpls_entries.len();
            for (idx, m) in mpls_entries.iter().enumerate() {
                parts.push(format!("mpls {}", m.label));
                if let Some(exp) = m.exp
                    && exp != 0
                {
                    parts.push(format!("exp {exp}"));
                }
                let default_bos = u8::from(idx + 1 == total);
                if let Some(bos) = m.bos
                    && bos != default_bos
                {
                    parts.push(format!("bos {bos}"));
                }
                if let Some(ttl) = m.ttl
                    && ttl != 64
                {
                    parts.push(format!("mplsttl {ttl}"));
                }
            }
        }
    } else if !pkt.has_ip_header
        && !existing.has_ethertype
        && pkt.inner_ethertype != 0x88B5
        && !(*protocol == Protocol::Mpls && matches!(pkt.inner_ethertype, 0x8847 | 0x8848))
    {
        parts.push(format!("ethertype 0x{:04x}", pkt.inner_ethertype));
    }

    if !existing.has_fcs && pkt.l2.fcs {
        parts.push(String::from("fcs"));
    }
    if !existing.has_badfcs && pkt.l2.bad_fcs {
        parts.push(String::from("badfcs"));
    }

    if pkt.has_ip_header {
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
            && let Some(ttl) = pkt.l3.ttl
            && ttl != default_ttl
        {
            parts.push(format!("ttl {ttl}"));
        }
        if !existing.has_dscp
            && let Some(dscp) = pkt.l3.dscp
            && dscp != 0
        {
            parts.push(format!("dscp {dscp}"));
        }
        if !existing.has_ecn
            && let Some(ecn) = pkt.l3.ecn
            && ecn != 0
        {
            parts.push(format!("ecn {ecn}"));
        }
        if is_ipv6
            && !existing.has_flowlabel
            && let Some(fl) = pkt.l3.flowlabel
            && fl != 0
        {
            parts.push(format!("flowlabel 0x{fl:x}"));
        }
        if !existing.has_ipid
            && let Some(ipid) = pkt.l3.ipid
            && (is_ipv6 || ipid != 0)
        {
            parts.push(format!("ipid 0x{ipid:04x}"));
        }
        if !is_ipv6 && !existing.has_df && pkt.l3.df {
            parts.push(String::from("df"));
        }
        if !existing.has_mf && pkt.l3.mf {
            parts.push(String::from("mf"));
        }
        if !existing.has_fragoffset
            && let Some(fo) = pkt.l3.frag_offset
            && fo != 0
        {
            parts.push(format!("fragoffset {fo}"));
        }
        if !existing.has_routeralert && pkt.l3.router_alert {
            parts.push(String::from("routeralert"));
        }
        if !is_ipv6 && !existing.has_bad_ip_checksum && pkt.l3.bad_ip_checksum {
            parts.push(String::from("badipchecksum"));
        }
    }

    // 5. Residual payload (`payload "..."` or `hexpayload "..."`).
    if !existing.has_payload && !pkt.dissection.residual_payload.is_empty() {
        let pmod = format_payload_modifier(&pkt.dissection.residual_payload);
        if !pmod.is_empty() {
            parts.push(pmod);
        }
    }

    // 6. Inter-packet wait modifier (`wait <u32><ns|us|ms|s|m>`).
    if let Some(w) = wait_opt {
        parts.push(w.to_string());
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
#[allow(clippy::too_many_arguments)]
fn update_shadow_state_after_statement(
    pkt: &DissectedPacket,
    caller: &DiscoveredHost,
    callee: &DiscoveredHost,
    ep: &ResolvedFrameEndpoints,
    verified_body: &str,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    tcp_connections: &mut HashMap<Canonical4Tuple, TcpStreamState>,
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
) {
    let scanned = ExistingTokens::scan(verified_body);
    let first_tok = Token::lexer(verified_body).flatten().next();
    let effective_protocol = match first_tok {
        Some(Token::Tcp) => Protocol::Tcp,
        Some(Token::Udp) => Protocol::Udp,
        Some(Token::Sctp) => Protocol::Sctp,
        Some(Token::Dccp) => Protocol::Dccp,
        Some(Token::Udplite) => Protocol::Udplite,
        Some(Token::Vlan) => Protocol::Vlan,
        Some(Token::Qinq) => Protocol::Qinq,
        Some(Token::Mpls) => Protocol::Mpls,
        _ => pkt.dissection.protocol,
    };

    let (src_host, dst_host, src_idx, dst_idx) = match ep.dir {
        Direction::LeftToRight => (caller, callee, ep.caller_idx, ep.callee_idx),
        Direction::RightToLeft => (callee, caller, ep.callee_idx, ep.caller_idx),
    };
    let src_ip = src_host
        .ip
        .or(pkt.src_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let dst_ip = if pkt.dst_ip.is_some_and(super::topology::is_unicast_ip) {
        dst_host.ip.or(pkt.dst_ip)
    } else {
        pkt.dst_ip.or(dst_host.ip)
    }
    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let is_ipv6 = src_ip.is_ipv6();

    let transport_override = pkt.dissection.explicit_transport.or(pkt.l4.transport);
    let default_srv_port =
        effective_default_srv_port(&effective_protocol, verified_body, transport_override);

    let (mut src_port, mut dst_port, port_slot) = if default_srv_port == 0 {
        let sp = if scanned.has_srcport {
            pkt.l4.src_port.unwrap_or(DEFAULT_SRC_PORT)
        } else {
            DEFAULT_SRC_PORT
        };
        let dp = if scanned.has_dstport {
            pkt.l4.dst_port.unwrap_or(0)
        } else {
            0
        };
        (sp, dp, None)
    } else {
        let (pair_key, src_is_b) = canonical_port_key(
            &effective_protocol,
            verified_body,
            transport_override,
            src_idx,
            dst_idx,
            ep.dir,
        );
        let pair_ports = endpoint_ports.entry(pair_key).or_default();

        let explicit_sp = if scanned.has_srcport {
            pkt.l4.src_port
        } else {
            None
        };
        let explicit_dp = if scanned.has_dstport {
            pkt.l4.dst_port
        } else {
            None
        };
        let query = PortQuery {
            protocol: &effective_protocol,
            dir: ep.dir,
            is_loopback: src_idx == dst_idx,
            src_is_b,
            default_srv_port,
        };
        let (s_port, d_port, src_is_server) =
            resolve_and_update_pair_ports(pair_ports, &query, explicit_sp, explicit_dp);

        (s_port, d_port, Some((pair_key, src_is_b, src_is_server)))
    };

    let src_is_server = port_slot.as_ref().is_some_and(|(_, _, sis)| *sis);
    let (l7_sp, l7_dp) = l7_builder_port_overrides(
        &effective_protocol,
        verified_body,
        ep.dir,
        is_ipv6,
        transport_override,
    );
    apply_builder_port_overrides(
        &effective_protocol,
        src_is_server,
        (scanned.has_srcport, scanned.has_dstport),
        (l7_sp, l7_dp),
        &mut src_port,
        &mut dst_port,
    );
    if l7_sp.is_some() || l7_dp.is_some() {
        writeback_port_slot(endpoint_ports, port_slot.as_ref(), src_port, dst_port);
    }

    if shadow_uses_tcp(&effective_protocol, verified_body, transport_override) {
        let is_fresh_syn = pkt.l4.tcp_flags.contains(&TcpFlag::Syn)
            && !pkt.l4.tcp_flags.contains(&TcpFlag::Ack);
        let initial_key = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
        if is_fresh_syn && tcp_connections.get(&initial_key).is_some_and(|s| s.closed) {
            if !scanned.has_srcport && !src_is_server {
                src_port = rotate_closed_client_port(
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    tcp_connections,
                );
                writeback_port_slot(endpoint_ports, port_slot.as_ref(), src_port, dst_port);
            } else if let Some(existing) = tcp_connections.get_mut(&initial_key) {
                existing.seq1 = DEFAULT_TCP_ISN;
                existing.seq2 = DEFAULT_TCP_ISN;
                existing.sent1 = false;
                existing.sent2 = false;
                existing.closed = false;
            }
        }

        let (key, is_stream_forward) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));
        let stream = tcp_connections.entry(key).or_insert(TcpStreamState {
            seq1: DEFAULT_TCP_ISN,
            seq2: DEFAULT_TCP_ISN,
            sent1: false,
            sent2: false,
            closed: false,
        });
        let (sender_seq, sender_sent) = if is_stream_forward {
            (&mut stream.seq1, &mut stream.sent1)
        } else {
            (&mut stream.seq2, &mut stream.sent2)
        };

        let seq_val = if scanned.has_seq {
            pkt.seq.unwrap_or(*sender_seq)
        } else {
            *sender_seq
        };

        let mut advance = pkt.l4_payload.len() as u32;
        if effective_protocol == Protocol::Tcp || scanned.has_tcp_flags {
            if pkt.l4.tcp_flags.contains(&TcpFlag::Syn) {
                advance += 1;
            }
            if pkt.l4.tcp_flags.contains(&TcpFlag::Fin) {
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
        if pkt.l4.tcp_flags.contains(&TcpFlag::Fin) || pkt.l4.tcp_flags.contains(&TcpFlag::Rst) {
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
        let assoc = sctp_associations
            .entry(assoc_key)
            .or_insert(SctpAssocState {
                vtag: default_vtag,
                tsn1: DEFAULT_TCP_ISN,
                tsn2: DEFAULT_TCP_ISN,
                sent1: false,
                sent2: false,
            });
        if let Some(v) = pkt.l4.sctp_params.as_ref().and_then(|p| p.vtag) {
            assoc.vtag = v;
        } else if verified_body.contains("vtag 0") {
            assoc.vtag = 0;
        }
        let (sender_tsn, sender_sent) = if is_assoc_forward {
            (&mut assoc.tsn1, &mut assoc.sent1)
        } else {
            (&mut assoc.tsn2, &mut assoc.sent2)
        };
        let tsn_val = if scanned.has_seq {
            pkt.seq.unwrap_or(*sender_tsn)
        } else {
            *sender_tsn
        };
        let next_t = tsn_val.wrapping_add(1);
        if !*sender_sent {
            *sender_tsn = next_t;
            *sender_sent = true;
        } else {
            *sender_tsn = modular_seq_max(*sender_tsn, next_t);
        }
    }
}
