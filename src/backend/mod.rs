//! Deterministic backend evaluation and `.pcap` / `PCAPNG` wire packet emission engine.
//!
//! This module evaluates a validated [`Program`] AST, resolves host endpoints across flow
//! invocations and inline `compile` frame statements, maintains transport-scoped bidirectional
//! port inheritance and canonical 4-tuple TCP sequence/acknowledgment state machines, derives
//! RFC 1112 IPv4 and RFC 2464 IPv6 multicast MAC addresses alongside declaration-order unicast
//! defaults, and emits nanosecond-precision wire frames via [`compile_program`] and [`generate_pcap`].

use crate::ast::*;
use crate::builders::l7::snmp::SnmpUsmKeyCache;
use crate::error::CompilerError;
use crate::packet::build_wire_packet;
use crate::pcap::write_capture_file_with_linktypes;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;
use std::collections::HashMap;

pub(crate) mod l2_l3_dispatch;
pub(crate) mod l7_dispatch;
pub(crate) mod state;

use l2_l3_dispatch::{
    L2L3DispatchContext, build_l3_stream_payload, try_build_l2_l3_or_sctp_packet,
};
use l7_dispatch::build_l7_packet_payload;
use state::{
    Canonical4Tuple, DEFAULT_SRC_PORT, EndpointPairPorts, PortPairKey, PortQuery, SctpAssocState,
    TcpStreamState, apply_builder_port_overrides, canonical_4tuple, canonical_host_pair_idx,
    classify_port_transport, default_dst_port, modular_seq_max, resolve_and_update_pair_ports,
    rotate_closed_client_port, writeback_port_slot,
};

/// Maximum number of frames emitted by a single program (enforced across `repeat` and nested `flow` calls).
pub const MAX_EMITTED_FRAMES: usize = 100_000;

/// Maximum cumulative compiled frame + comment bytes emitted by a single program (`300 MiB`).
const MAX_COMPILED_TOTAL_BYTES: usize = 300 * 1024 * 1024;

/// Safety depth cap guarding nested `flow` execution against programmatic AST cycles.
const MAX_FLOW_DEPTH: usize = 64;

/// Compiled wire frame paired with nanosecond timestamp, optional PCAPNG comment, and linktype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFrame {
    /// Raw synthesized frame bytes (Ethernet II or `LINUX_SLL2` for MCTP protocols).
    pub data: Vec<u8>,
    /// Capture timestamp in nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Optional per-packet comment propagated from `FrameStatement::comment`.
    pub comment: Option<String>,
    /// Standard libpcap/PCAPNG link-layer header type (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276`).
    pub linktype: u32,
}

/// Formats a [`CompilerError`] into a clean human-readable message without `Debug` enum wrappers.
pub(crate) fn err_msg(err: CompilerError) -> String {
    match err {
        CompilerError::BackendError(msg) => msg,
        other => alloc::format!("{}", other),
    }
}

/// Resolves a host definition for a given argument in a flow invocation from the environment.
///
/// # Examples
/// ```
/// use std::collections::HashMap;
/// use frameassembly::ast::{Argument, HostDef};
/// use frameassembly::backend::resolve_endpoint;
///
/// let mut env = HashMap::new();
/// env.insert("h1", HostDef { name: "h1", ip: None, mac: Some([0; 6]), span: (0, 2) });
/// assert!(resolve_endpoint(&Argument::Variable("h1"), &env).is_ok());
/// ```
///
/// # Errors
/// Returns a `String` error if the variable name is not defined in the environment.
pub fn resolve_endpoint<'a>(
    arg: &Argument<'a>,
    env: &HashMap<&'a str, HostDef<'a>>,
) -> Result<HostDef<'a>, String> {
    match arg {
        Argument::Variable(var_name) => {
            if let Some(host_def) = env.get(var_name) {
                Ok(host_def.clone())
            } else if let Some((_, host_def)) = env
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(var_name))
            {
                Ok(host_def.clone())
            } else {
                Err(alloc::format!("Undefined variable: '{}'", var_name))
            }
        }
    }
}

/// Derives an Ethernet MAC address for an endpoint following RFC 2464, RFC 1112, or caller/callee defaults.
pub(crate) fn derive_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    is_caller: bool,
) -> [u8; 6] {
    let idx = usize::from(!is_caller);
    derive_host_mac(host_mac, stmt_mac, ip, idx)
}

/// Derives an Ethernet MAC address using statement override, host MAC, multicast RFCs, or 1-based host declaration index.
fn derive_host_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    host_index: usize,
) -> [u8; 6] {
    if let Some(mac) = stmt_mac {
        return mac;
    }
    if let Some(mac) = host_mac {
        return mac;
    }
    match ip {
        Some(IpAddr::V4(v4)) if v4.is_broadcast() => {
            return [0xFF; 6];
        }
        Some(IpAddr::V6(v6)) if v6.octets()[0] == 0xFF => {
            let octets = v6.octets();
            return [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]];
        }
        Some(IpAddr::V4(v4)) if (224..=239).contains(&v4.octets()[0]) => {
            let octets = v4.octets();
            return [0x01, 0x00, 0x5E, octets[1] & 0x7F, octets[2], octets[3]];
        }
        _ => {}
    }
    let id = (host_index as u32).saturating_add(1).to_be_bytes();
    [0x00, 0x00, id[0], id[1], id[2], id[3]]
}

/// Returns `true` when `protocol` natively runs over SCTP without an explicit `transport sctp` modifier.
pub(crate) fn is_native_sctp(protocol: &Protocol) -> bool {
    if (*protocol as usize) >= 206 {
        return protocol.meta().is_native_sctp();
    }
    matches!(
        protocol,
        Protocol::Ngap
            | Protocol::S1ap
            | Protocol::M3ua
            | Protocol::Xnap
            | Protocol::F1ap
            | Protocol::E1ap
            | Protocol::X2ap
    )
}

/// Determines if the given protocol uses TCP transport based on protocol defaults and overrides.
pub(crate) fn is_tcp_protocol(protocol: &Protocol, transport: Option<TransportProto>) -> bool {
    if matches!(
        protocol,
        Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite | Protocol::Mdns
    ) || is_native_sctp(protocol)
    {
        return false;
    }
    if *protocol == Protocol::Tcp {
        return true;
    }
    if let Some(transport) = transport {
        return match transport {
            TransportProto::Tcp => true,
            TransportProto::Udp
            | TransportProto::Sctp
            | TransportProto::Dccp
            | TransportProto::Udplite => false,
        };
    }
    if (*protocol as usize) >= 206 {
        return protocol.meta().default_tcp;
    }
    matches!(
        protocol,
        Protocol::Bgp
            | Protocol::Openflow
            | Protocol::Ldp
            | Protocol::Bmp
            | Protocol::Rpkirtr
            | Protocol::Tacacs
            | Protocol::Ftp
            | Protocol::Ssh
            | Protocol::Telnet
            | Protocol::Http
            | Protocol::Http2
            | Protocol::Grpc
            | Protocol::Websocket
            | Protocol::Tls
            | Protocol::Rtsp
            | Protocol::Smtp
            | Protocol::Imap
            | Protocol::Pop3
            | Protocol::Ldap
            | Protocol::Smb
            | Protocol::Redis
            | Protocol::Mysql
            | Protocol::Postgres
            | Protocol::Mqtt
            | Protocol::Amqp
            | Protocol::Whois
            | Protocol::S7comm
            | Protocol::Opcua
            | Protocol::Modbus
            | Protocol::Nfs
            | Protocol::Memcached
            | Protocol::Dnp3
            | Protocol::Ethernetip
            | Protocol::Dcerpc
            | Protocol::Ntlm
            | Protocol::Rdp
            | Protocol::Socks
            | Protocol::Vnc
            | Protocol::Doh
            | Protocol::Ocsp
            | Protocol::Bittorrent
            | Protocol::Irc
            | Protocol::Iec104
            | Protocol::Mms
            | Protocol::S7commplus
            | Protocol::Gesrtp
            | Protocol::Netconf
            | Protocol::Diameter
            | Protocol::Mongodb
            | Protocol::Tns
            | Protocol::Iscsi
            | Protocol::Nvmetcp
            | Protocol::Sccp
            | Protocol::Synchrophasor
            | Protocol::Melsec
            | Protocol::Doip
            | Protocol::Rocplus
            | Protocol::H323
            | Protocol::Mssql
            | Protocol::Kafka
            | Protocol::Zabbix
            | Protocol::Icap
            | Protocol::Pcep
            | Protocol::Ams
            | Protocol::Dlms
            | Protocol::Pcom
            | Protocol::Nbss
            | Protocol::Smb1
            | Protocol::Agentx
            | Protocol::Smpp
            | Protocol::Cql
            | Protocol::Drda
            | Protocol::P9
            | Protocol::Isns
            | Protocol::Proxyproto
    )
}

/// Determines whether a parsed statement uses TCP transport, accounting for H.323 RAS vs H.225 signaling.
pub(crate) fn statement_uses_tcp(stmt: &FrameStatement<'_>) -> bool {
    if stmt.protocol == Protocol::H323 {
        if let Some(transport) = stmt.l4.transport {
            return transport == TransportProto::Tcp;
        }
        if let Some(ProtocolSpec::H323(spec)) = &stmt.protocol_spec {
            return !crate::builders::l7::is_h323_ras(spec, stmt.l4.transport);
        }
        return true;
    }
    is_tcp_protocol(&stmt.protocol, stmt.l4.transport)
}

/// Resolves `(src_port, dst_port)` and updates canonical transport-scoped [`EndpointPairPorts`].
fn resolve_and_record_ports(
    stmt: &FrameStatement<'_>,
    src_idx: usize,
    dst_idx: usize,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
) -> (u16, u16, Option<(PortPairKey, bool, bool)>) {
    let default_srv_port = match (&stmt.protocol, stmt.l4.transport) {
        (Protocol::Profinet, Some(TransportProto::Udp)) => 34964,
        (Protocol::Ethercat, Some(TransportProto::Udp)) => 34980,
        (Protocol::Ecpri, Some(TransportProto::Udp)) => 44798,
        (Protocol::L2tp, transport)
            if transport != Some(TransportProto::Udp)
                && matches!(
                    &stmt.protocol_spec,
                    Some(ProtocolSpec::L2tp(spec)) if spec.version == Some(3)
                ) =>
        {
            0
        }
        (Protocol::H323, transport)
            if matches!(
                &stmt.protocol_spec,
                Some(ProtocolSpec::H323(spec))
                    if crate::builders::l7::is_h323_ras(spec, transport)
            ) =>
        {
            1719
        }
        (Protocol::H323, Some(TransportProto::Udp)) => 1719,
        (Protocol::Bfd, _) if matches!(&stmt.protocol_spec, Some(ProtocolSpec::Bfd(spec)) if spec.sbfd) => {
            7784
        }
        (Protocol::Capwap, _) if matches!(&stmt.protocol_spec, Some(ProtocolSpec::Capwap(spec)) if spec.is_data) => {
            5247
        }
        _ => default_dst_port(&stmt.protocol, stmt.pdu_type.as_ref()),
    };
    if default_srv_port == 0 {
        let src_port = stmt.src_port.unwrap_or(DEFAULT_SRC_PORT);
        let dst_port = stmt.dst_port.unwrap_or(0);
        return (src_port, dst_port, None);
    }

    let transport_class =
        classify_port_transport(&stmt.protocol, stmt.l4.transport, statement_uses_tcp(stmt));
    let (first_idx, second_idx, src_is_b) = canonical_host_pair_idx(src_idx, dst_idx, stmt.dir);
    let pair_key = (first_idx, second_idx, transport_class);
    let pair_ports = endpoint_ports.entry(pair_key).or_default();
    let query = PortQuery {
        protocol: &stmt.protocol,
        dir: stmt.dir,
        is_loopback: src_idx == dst_idx,
        src_is_b,
        default_srv_port,
    };
    let (resolved_src_port, resolved_dst_port, src_is_server) =
        resolve_and_update_pair_ports(pair_ports, &query, stmt.src_port, stmt.dst_port);

    (
        resolved_src_port,
        resolved_dst_port,
        Some((pair_key, src_is_b, src_is_server)),
    )
}

/// Looks up a host's 0-based declaration index without allocating on exact case matches.
fn lookup_host_index(
    name: &str,
    exact: &HashMap<&str, usize>,
    lower: &HashMap<String, usize>,
    fallback: usize,
) -> usize {
    if let Some(&idx) = exact.get(name) {
        idx
    } else {
        lower
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or(fallback)
    }
}

/// Synthesizes a single wire frame from a resolved [`FrameStatement`] and updates backend state.
fn execute_statement<'a>(
    stmt: &FrameStatement<'_>,
    caller_ep: &HostDef<'_>,
    callee_ep: &HostDef<'_>,
    state: &mut ExecutionState<'a>,
) -> Result<(), String> {
    if state.packet_buffer.len() >= MAX_EMITTED_FRAMES {
        return Err(alloc::format!(
            "Program exceeds maximum emitted frame limit ({MAX_EMITTED_FRAMES})"
        ));
    }

    let (src_host, dst_host) = match stmt.dir {
        Direction::LeftToRight => (caller_ep, callee_ep),
        Direction::RightToLeft => (callee_ep, caller_ep),
    };

    let src_ip = src_host
        .ip
        .unwrap_or(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED));
    let mut dst_ip = dst_host
        .ip
        .unwrap_or(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED));

    let src_idx = lookup_host_index(
        src_host.name,
        state.host_indices_exact,
        state.host_indices,
        0,
    );
    let dst_idx = lookup_host_index(
        dst_host.name,
        state.host_indices_exact,
        state.host_indices,
        1,
    );

    let src_mac = derive_host_mac(src_host.mac, stmt.l2.src_mac, src_host.ip, src_idx);
    let mut dst_mac = derive_host_mac(dst_host.mac, stmt.l2.dst_mac, dst_host.ip, dst_idx);

    // Stage 1: Transport-scoped canonical endpoint-pair port inheritance
    let (mut src_port, mut dst_port, port_slot) =
        resolve_and_record_ports(stmt, src_idx, dst_idx, &mut state.endpoint_ports);

    let payload_bytes = stmt.effective_payload().unwrap_or(&[]);

    let mut effective_l3 = stmt.l3.clone();
    if effective_l3.ttl.is_none() {
        if matches!(
            stmt.protocol,
            Protocol::Ndp | Protocol::Vrrp | Protocol::Bfd
        ) || (stmt.protocol == Protocol::Arp && src_ip.is_ipv6())
            || (stmt.protocol == Protocol::Rip && src_ip.is_ipv6())
        {
            effective_l3.ttl = Some(255);
        } else if stmt.protocol == Protocol::Eigrp {
            effective_l3.ttl = Some(2);
        } else if matches!(
            stmt.protocol,
            Protocol::Igmp
                | Protocol::Mld
                | Protocol::Ospf
                | Protocol::Pim
                | Protocol::Hsrp
                | Protocol::Glbp
                | Protocol::Llmnr
                | Protocol::Babel
        ) || (stmt.protocol == Protocol::Rip && !src_ip.is_ipv6())
        {
            effective_l3.ttl = Some(1);
        }
    }

    let ctx = crate::builders::WireContext {
        src_ip,
        dst_ip,
        src_mac,
        dst_mac,
        transport: stmt.l4.transport,
        src_port,
        dst_port,
        seq: stmt.seq,
        ack: stmt.ack_num,
        l2: &stmt.l2,
        l3: &effective_l3,
        l4: &stmt.l4,
    };

    let src_is_server = port_slot
        .as_ref()
        .is_some_and(|(_, _, is_server)| *is_server);
    let l7_dispatch = build_l7_packet_payload(&ctx, stmt, payload_bytes);
    if let Some(dispatch_result) = &l7_dispatch {
        apply_builder_port_overrides(
            &stmt.protocol,
            src_is_server,
            (stmt.src_port.is_some(), stmt.dst_port.is_some()),
            (dispatch_result.src_port, dispatch_result.dst_port),
            &mut src_port,
            &mut dst_port,
        );
        writeback_port_slot(
            &mut state.endpoint_ports,
            port_slot.as_ref(),
            src_port,
            dst_port,
        );
        if let Some(target_ip) = dispatch_result.target_ip {
            let apply_target = stmt.protocol == Protocol::Mdns
                || dst_ip.is_unspecified()
                || dst_ip.is_multicast()
                || dst_ip == IpAddr::V4(core::net::Ipv4Addr::BROADCAST);
            if apply_target && dst_ip != target_ip {
                dst_ip = target_ip;
                dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            }
        }
    }

    let snmp_payload = match stmt.protocol {
        Protocol::Snmp1 => Some(crate::builders::l7::snmp::build_snmp1_payload(
            stmt, src_ip,
        )?),
        Protocol::Snmp2 => Some(crate::builders::l7::snmp::build_snmp2_payload(stmt)?),
        Protocol::Snmp3 => Some(crate::builders::l7::snmp::build_snmp3_payload_with_cache(
            stmt,
            Some(&mut state.snmp_usm_cache),
        )?),
        _ => None,
    };

    // Stage 2: Canonical 4-Tuple TCP Sequence and Acknowledgment State Machine
    let mut final_seq = stmt.seq;
    let mut final_ack_num = stmt.ack_num;

    let is_stream_tcp = statement_uses_tcp(stmt);

    if is_stream_tcp {
        let is_fresh_syn =
            stmt.flags.contains(&TcpFlag::Syn) && !stmt.flags.contains(&TcpFlag::Ack);
        let initial_key = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
        if is_fresh_syn
            && state
                .tcp_connections
                .get(&initial_key)
                .is_some_and(|stream| stream.closed)
        {
            if stmt.src_port.is_none() && !src_is_server {
                src_port = rotate_closed_client_port(
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    &state.tcp_connections,
                );
                writeback_port_slot(
                    &mut state.endpoint_ports,
                    port_slot.as_ref(),
                    src_port,
                    dst_port,
                );
            } else if let Some(existing) = state.tcp_connections.get_mut(&initial_key) {
                existing.seq1 = 1000;
                existing.seq2 = 1000;
                existing.sent1 = false;
                existing.sent2 = false;
                existing.closed = false;
            }
        }

        let (key, is_stream_forward) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));

        let stream = state.tcp_connections.entry(key).or_insert(TcpStreamState {
            seq1: 1000,
            seq2: 1000,
            sent1: false,
            sent2: false,
            closed: false,
        });

        let (sender_seq, receiver_seq, sender_sent) = if is_stream_forward {
            (&mut stream.seq1, &mut stream.seq2, &mut stream.sent1)
        } else {
            (&mut stream.seq2, &mut stream.seq1, &mut stream.sent2)
        };

        let seq_val = stmt.seq.unwrap_or(*sender_seq);
        final_seq = Some(seq_val);

        let should_set_ack = stmt.flags.contains(&TcpFlag::Ack)
            || (stmt.protocol != Protocol::Tcp && stmt.flags.is_empty());
        if final_ack_num.is_none() && should_set_ack {
            final_ack_num = Some(*receiver_seq);
        }

        let payload_len = if let Some(dispatch_result) = &l7_dispatch {
            dispatch_result.payload.len() as u32
        } else if let Some(snmp_pdu) = &snmp_payload {
            snmp_pdu.len() as u32
        } else if let Some((l3_payload, _)) = build_l3_stream_payload(stmt, &ctx, payload_bytes) {
            l3_payload.len() as u32
        } else {
            payload_bytes.len() as u32
        };

        let mut advance = payload_len;
        if stmt.flags.contains(&TcpFlag::Syn) {
            advance += 1;
        }
        if stmt.flags.contains(&TcpFlag::Fin) {
            advance += 1;
        }
        let candidate_next = seq_val.wrapping_add(advance);
        if !*sender_sent {
            *sender_seq = candidate_next;
            *sender_sent = true;
        } else {
            *sender_seq = modular_seq_max(*sender_seq, candidate_next);
        }
        if stmt.flags.contains(&TcpFlag::Fin) || stmt.flags.contains(&TcpFlag::Rst) {
            stream.closed = true;
        }
    }

    let dispatch_ctx = L2L3DispatchContext {
        src_host,
        dst_host,
        src_ip,
        dst_ip,
        src_mac,
        dst_mac,
        effective_l3: &effective_l3,
        wire_ctx: &ctx,
        payload_bytes,
        final_seq,
        final_ack_num,
        src_is_server,
    };

    let packet_data: Vec<u8> = if let Some(frame_result) = try_build_l2_l3_or_sctp_packet(
        stmt,
        &dispatch_ctx,
        &mut src_port,
        &mut dst_port,
        port_slot.as_ref(),
        &mut state.endpoint_ports,
        &mut state.sctp_associations,
    ) {
        frame_result?
    } else {
        let (effective_dst_ip, effective_dst_mac) = (dst_ip, dst_mac);

        let (actual_payload, is_tcp) = if let Some(dispatch_result) = l7_dispatch {
            (dispatch_result.payload, dispatch_result.is_tcp)
        } else if let Some(snmp_pdu) = snmp_payload {
            (snmp_pdu, is_stream_tcp)
        } else if let Some(l3_stream) = build_l3_stream_payload(stmt, &ctx, payload_bytes) {
            l3_stream
        } else {
            match stmt.protocol {
                Protocol::Tcp => (payload_bytes.to_vec(), true),
                Protocol::Udp => (payload_bytes.to_vec(), false),
                _ => unreachable!(),
            }
        };

        if !matches!(
            stmt.protocol,
            Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
        ) && (stmt.l4.transport == Some(TransportProto::Sctp)
            || (stmt.l4.transport.is_none() && is_native_sctp(&stmt.protocol)))
        {
            let (assoc_key, is_assoc_forward) =
                canonical_4tuple((src_ip, src_port), (effective_dst_ip, dst_port));
            let assoc = state
                .sctp_associations
                .entry(assoc_key)
                .or_insert(SctpAssocState {
                    vtag: 0x1234_5678,
                    tsn1: 1000,
                    tsn2: 1000,
                    sent1: false,
                    sent2: false,
                });
            let sctp_params = stmt.l4.sctp_params.as_ref();
            let vtag = if let Some(vtag_override) = sctp_params.and_then(|params| params.vtag) {
                assoc.vtag = vtag_override;
                vtag_override
            } else {
                assoc.vtag
            };
            let (sender_tsn, sender_sent) = if is_assoc_forward {
                (&mut assoc.tsn1, &mut assoc.sent1)
            } else {
                (&mut assoc.tsn2, &mut assoc.sent2)
            };
            let tsn = if let Some(explicit_tsn) = stmt.seq {
                let next_tsn = explicit_tsn.wrapping_add(1);
                if !*sender_sent {
                    *sender_tsn = next_tsn;
                    *sender_sent = true;
                } else {
                    *sender_tsn = modular_seq_max(*sender_tsn, next_tsn);
                }
                explicit_tsn
            } else {
                let current_tsn = *sender_tsn;
                *sender_tsn = current_tsn.wrapping_add(1);
                *sender_sent = true;
                current_tsn
            };
            let stream = sctp_params.and_then(|params| params.stream).unwrap_or(0);
            let ssn = sctp_params.and_then(|params| params.ssn).unwrap_or(0);
            let default_ppid = match stmt.protocol {
                Protocol::Ngap => 60,
                Protocol::S1ap => 18,
                Protocol::Diameter => 46,
                Protocol::M3ua => 3,
                Protocol::Xnap => 61,
                Protocol::F1ap => 62,
                Protocol::E1ap => 64,
                Protocol::X2ap => 27,
                Protocol::M2pa => 5,
                Protocol::M2ua => 2,
                Protocol::Sua => 4,
                Protocol::Iua => 1,
                Protocol::V5ua => 6,
                Protocol::Dua => 10,
                Protocol::Bicc => 8,
                Protocol::Hnbap => 20,
                Protocol::Rua => 19,
                Protocol::Sbcap => 24,
                Protocol::M2ap => 43,
                Protocol::M3ap => 44,
                Protocol::Lcsap => 29,
                Protocol::Nbap => 25,
                Protocol::E2ap => 70,
                Protocol::Q931 => 13,
                Protocol::Rtcdc => 50,
                Protocol::W1ap => 73,
                _ => 0,
            };
            let ppid = sctp_params
                .and_then(|params| params.ppid)
                .unwrap_or(default_ppid);
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                actual_payload
            } else {
                crate::builders::l4::build_sctp_l7_packet(
                    src_ip,
                    effective_dst_ip,
                    src_port,
                    dst_port,
                    vtag,
                    tsn,
                    stream,
                    ssn,
                    ppid,
                    &actual_payload,
                    stmt.l4.bad_checksum,
                )
                .map_err(err_msg)?
            };
            let ip_pkt = crate::packet::build_ip_packet(
                src_ip,
                effective_dst_ip,
                132,
                &effective_l3,
                &l4_payload,
            )
            .map_err(err_msg)?;
            crate::packet::build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        } else {
            let flags = if is_tcp && stmt.flags.is_empty() {
                vec![TcpFlag::Psh, TcpFlag::Ack]
            } else {
                stmt.flags.clone()
            };

            build_wire_packet(
                src_ip,
                effective_dst_ip,
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                &effective_l3,
                &stmt.l4,
                is_tcp,
                src_port,
                dst_port,
                &flags,
                final_seq,
                final_ack_num,
                stmt.win,
                stmt.urgent,
                Some(&actual_payload),
            )
            .map_err(err_msg)?
        }
    };

    let linktype = if matches!(
        stmt.protocol,
        Protocol::Mctp | Protocol::Mctpc | Protocol::Pldm | Protocol::Spdm | Protocol::Nvmemi
    ) {
        crate::pcap::LINKTYPE_LINUX_SLL2
    } else {
        crate::pcap::LINKTYPE_ETHERNET
    };
    let frame_bytes = packet_data
        .len()
        .saturating_add(stmt.comment.as_ref().map_or(0, String::len));
    let next_total_bytes = state
        .total_compiled_bytes
        .checked_add(frame_bytes)
        .ok_or_else(|| {
            alloc::format!(
                "Total compiled output exceeds maximum budget of {MAX_COMPILED_TOTAL_BYTES} bytes"
            )
        })?;
    if next_total_bytes > MAX_COMPILED_TOTAL_BYTES {
        return Err(alloc::format!(
            "Total compiled output ({next_total_bytes} bytes) exceeds maximum budget of {MAX_COMPILED_TOTAL_BYTES} bytes"
        ));
    }
    state.total_compiled_bytes = next_total_bytes;
    state.packet_buffer.push(CompiledFrame {
        data: packet_data,
        timestamp_ns: state.current_time_ns,
        comment: stmt.comment.clone(),
        linktype,
    });
    let wait_time = stmt.wait.unwrap_or(10_000_000); // 10ms default post-packet delay
    state.current_time_ns = state.current_time_ns.saturating_add(wait_time);
    Ok(())
}

/// Mutable compiler state threaded across recursive `compile`, `flow`, and `repeat` execution.
struct ExecutionState<'a> {
    /// Global declared hosts mapped by source identifier.
    env: &'a HashMap<&'a str, HostDef<'a>>,
    /// Exact-case host declaration indices for zero-allocation common-case lookups.
    host_indices_exact: &'a HashMap<&'a str, usize>,
    /// Lowercased host declaration indices for case-insensitive fallback lookups.
    host_indices: &'a HashMap<String, usize>,
    /// Declared flow templates mapped by lowercase identifier.
    flows: &'a HashMap<String, &'a FlowDef<'a>>,
    /// Monotonic simulated wire clock in nanoseconds.
    current_time_ns: u64,
    /// Per-(host-pair, transport) active port inheritance state.
    endpoint_ports: HashMap<PortPairKey, EndpointPairPorts>,
    /// Per-4-tuple TCP sequence and teardown tracking state.
    tcp_connections: HashMap<Canonical4Tuple, TcpStreamState>,
    /// Per-4-tuple SCTP association verification tag and TSN tracking state.
    sctp_associations: HashMap<Canonical4Tuple, SctpAssocState>,
    /// Per-compile SNMPv3 USM localized-key cache avoiding repeated 1 MiB key-stretching loops.
    snmp_usm_cache: SnmpUsmKeyCache,
    /// Cumulative compiled frame + comment byte count enforced against [`MAX_COMPILED_TOTAL_BYTES`].
    total_compiled_bytes: usize,
    /// Accumulated compiled frames with timestamps and optional comments.
    packet_buffer: Vec<CompiledFrame>,
}

/// Resolves an endpoint name against local `flow` parameter bindings first, then global `hosts`.
fn resolve_host_or_param<'a>(
    name: &'a str,
    param_map: Option<&HashMap<String, HostDef<'a>>>,
    env: &HashMap<&'a str, HostDef<'a>>,
    is_caller: bool,
) -> Result<HostDef<'a>, String> {
    if let Some(params) = param_map
        && let Some(endpoint) = params.get(&name.to_ascii_lowercase())
    {
        return Ok(endpoint.clone());
    }
    resolve_endpoint(&Argument::Variable(name), env).map_err(|err| {
        if param_map.is_some() {
            if is_caller {
                alloc::format!("Unknown caller '{}' in flow", name)
            } else {
                alloc::format!("Unknown callee '{}' in flow", name)
            }
        } else {
            err
        }
    })
}

/// Evaluates a single `flow` template invocation with optional caller parameter bindings.
fn execute_flow_invocation<'a>(
    invocation: &TemplateInvocation<'a>,
    outer_params: Option<&HashMap<String, HostDef<'a>>>,
    state: &mut ExecutionState<'a>,
    depth: usize,
) -> Result<(), String> {
    if depth >= MAX_FLOW_DEPTH {
        return Err(alloc::format!(
            "Flow nesting depth exceeded maximum limit ({MAX_FLOW_DEPTH}) invoking '{}'",
            invocation.name
        ));
    }
    let flow = state
        .flows
        .get(&invocation.name.to_ascii_lowercase())
        .copied()
        .ok_or_else(|| alloc::format!("Undefined flow: '{}'", invocation.name))?;

    if flow.params.len() != invocation.args.len() {
        return Err(alloc::format!(
            "Flow '{}' expects {} arguments, got {}",
            flow.name,
            flow.params.len(),
            invocation.args.len()
        ));
    }

    let mut param_map = HashMap::new();
    for (arg_index, param_name) in flow.params.iter().enumerate() {
        let Argument::Variable(var_name) = &invocation.args[arg_index];
        let endpoint = resolve_host_or_param(var_name, outer_params, state.env, false)?;
        param_map.insert(param_name.to_ascii_lowercase(), endpoint);
    }

    if !flow.body.is_empty() {
        execute_flow_statements(&flow.body, Some(&param_map), state, depth + 1)
    } else {
        for stmt in &flow.statements {
            let caller_ep =
                resolve_host_or_param(stmt.caller.node, Some(&param_map), state.env, true)?;
            let callee_ep =
                resolve_host_or_param(stmt.callee.node, Some(&param_map), state.env, false)?;
            execute_statement(stmt, &caller_ep, &callee_ep, state)?;
        }
        Ok(())
    }
}

/// Recursively executes `flow` body statements including inline frames, nested calls, and `repeat` loops.
fn execute_flow_statements<'a>(
    body: &[FlowStatement<'a>],
    param_map: Option<&HashMap<String, HostDef<'a>>>,
    state: &mut ExecutionState<'a>,
    depth: usize,
) -> Result<(), String> {
    for item in body {
        match item {
            FlowStatement::Frame(stmt) => {
                let caller_ep =
                    resolve_host_or_param(stmt.caller.node, param_map, state.env, true)?;
                let callee_ep =
                    resolve_host_or_param(stmt.callee.node, param_map, state.env, false)?;
                execute_statement(stmt, &caller_ep, &callee_ep, state)?;
            }
            FlowStatement::Invocation(inv) => {
                execute_flow_invocation(inv, param_map, state, depth)?;
            }
            FlowStatement::Repeat { count, body, .. } => {
                for iter_idx in 0..*count {
                    let before = state.packet_buffer.len();
                    execute_flow_statements(body, param_map, state, depth)?;
                    if iter_idx == 0 && state.packet_buffer.len() == before {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Recursively executes `compile` block statements including invocations, inline frames, and `repeat` loops.
fn execute_run_statements<'a>(
    statements: &[RunStatement<'a>],
    state: &mut ExecutionState<'a>,
) -> Result<(), String> {
    for stmt in statements {
        match stmt {
            RunStatement::Invocation(inv) => {
                execute_flow_invocation(inv, None, state, 0)?;
            }
            RunStatement::Frame(frame_stmt) => {
                let caller_ep =
                    resolve_endpoint(&Argument::Variable(frame_stmt.caller.node), state.env)?;
                let callee_ep =
                    resolve_endpoint(&Argument::Variable(frame_stmt.callee.node), state.env)?;
                execute_statement(frame_stmt, &caller_ep, &callee_ep, state)?;
            }
            RunStatement::Repeat { count, body, .. } => {
                for iter_idx in 0..*count {
                    let before = state.packet_buffer.len();
                    execute_run_statements(body, state)?;
                    if iter_idx == 0 && state.packet_buffer.len() == before {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Synthesized [`CompiledFrame`] buffer paired with resolved `(host_name, ip_addr)` mappings.
type CompiledProgramWithMetadata = (Vec<CompiledFrame>, Vec<(String, IpAddr)>);

/// Evaluates the [`Program`] AST and synthesizes [`CompiledFrame`] packets paired with resolved host
/// IP name mappings (`(host_name, ip_addr)` for PCAPNG `NameResolutionBlock` emission).
///
/// # Errors
/// Returns a `String` error if endpoint resolution, frame count limits ([`MAX_EMITTED_FRAMES`]),
/// or wire packet construction fails.
pub fn compile_program_with_metadata(
    program: &Program,
) -> Result<CompiledProgramWithMetadata, String> {
    let mut env = HashMap::new();
    let mut host_indices_exact = HashMap::new();
    let mut host_indices = HashMap::new();
    let mut hosts_meta = Vec::new();
    for (idx, host) in program.hosts.iter().enumerate() {
        env.insert(host.name, host.clone());
        host_indices_exact.insert(host.name, idx);
        host_indices.insert(host.name.to_ascii_lowercase(), idx);
        if let Some(ip) = host.ip {
            hosts_meta.push((host.name.to_string(), ip));
        }
    }

    let mut flows = HashMap::new();
    for flow in &program.flows {
        flows.insert(flow.name.to_ascii_lowercase(), flow);
    }

    let mut state = ExecutionState {
        env: &env,
        host_indices_exact: &host_indices_exact,
        host_indices: &host_indices,
        flows: &flows,
        current_time_ns: 1_700_000_000_000_000_000,
        endpoint_ports: HashMap::new(),
        tcp_connections: HashMap::new(),
        sctp_associations: HashMap::new(),
        snmp_usm_cache: SnmpUsmKeyCache::default(),
        total_compiled_bytes: 0,
        packet_buffer: Vec::new(),
    };

    execute_run_statements(&program.compile_block, &mut state)?;
    Ok((state.packet_buffer, hosts_meta))
}

/// Evaluates the [`Program`] AST and synthesizes raw Ethernet frames paired with nanosecond timestamps in memory.
///
/// # Examples
/// ```
/// use frameassembly::parser::parse_program;
/// use frameassembly::backend::compile_program;
///
/// let src = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\nflow f(c, s) { c -> s icmp echorequest }\ncompile { f(a, b) }";
/// let program = parse_program(src).unwrap();
/// let packets = compile_program(&program).unwrap();
/// assert_eq!(packets.len(), 1);
/// ```
///
/// # Errors
/// Returns a `String` error if endpoint resolution or wire packet construction fails.
pub fn compile_program(program: &Program) -> Result<Vec<(Vec<u8>, u64)>, String> {
    let (frames, _) = compile_program_with_metadata(program)?;
    Ok(frames
        .into_iter()
        .map(|frame| (frame.data, frame.timestamp_ns))
        .collect())
}

/// Evaluates the AST and writes the output capture file at `output_path`.
///
/// Writes classic libpcap (`.pcap`) when `output_path` ends with `.pcap` (case-insensitive)
/// and metadata-rich `PCAPNG` (with host `NameResolutionBlock` records and packet comments)
/// otherwise via [`write_capture_file_with_linktypes`].
///
/// # Examples
/// ```no_run
/// use frameassembly::ast::Program;
/// use frameassembly::backend::generate_pcap;
///
/// let program = Program { hosts: vec![], flows: vec![], compile_block: vec![] };
/// generate_pcap(&program, "output.pcap").unwrap();
/// ```
///
/// # Errors
/// Returns a `String` containing the error message if:
/// * Network endpoints cannot be resolved.
/// * Capture serialization or file writing fails.
/// * Packet length or protocol limits are exceeded.
pub fn generate_pcap(program: &Program, output_path: &str) -> Result<(), String> {
    let (frames, hosts) = compile_program_with_metadata(program)?;
    let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames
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
    write_capture_file_with_linktypes(&raw_meta, &hosts, output_path)
}

#[cfg(test)]
mod tests;
