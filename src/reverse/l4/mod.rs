//! Layer 4 transport protocol (`tcp`, `udp`, `sctp`, `dccp`, `udplite`) PCAP-to-`.frasm` decompilers.
//!
//! This module organizes the Layer 4 transport header dissectors for FrameAssembly's PCAP and
//! PCAPNG to `.frasm` reverse decompiler pipeline and coordinates universal L4-carried Layer 7
//! dispatch ([`dissect_sctp_packet`], [`dissect_dccp_packet`], [`dissect_udplite_packet`]):
//! - [`tcp`]: RFC 9293 TCP header slicing, sequence/acknowledgment/window extraction, and RFC 7323,
//!   RFC 5925, and RFC 8684 option parsing (`mss`, `wscale`, `sackperm`, `tsval`, `tsecr`,
//!   `tcpao`, `mptcp`).
//! - [`udp`]: RFC 768 UDP datagram header slicing and port extraction.
//! - [`sctp`]: RFC 9260 SCTP common header, verification tag (`vtag`), and chunk (`data`, `init`,
//!   `initack`, `sack`, `heartbeat`, `heartbeatack`, `abort`, `shutdown`, `shutdownack`,
//!   `shutdowncomplete`, `cookieecho`, `cookieack`) decompilation.
//! - [`dccp`]: RFC 4340 DCCP extended/short header parsing and canonical `DCCP-Data` L7 promotion.
//! - [`udplite`]: RFC 3828 UDP-Lite header slicing, `coverage` recovery, and `cscov == 0` L7 promotion.

use alloc::vec::Vec;

use core::fmt::Write as _;

use crate::ast::{L4Modifiers, SctpParams, TransportProto};
use crate::reverse::l7::L7EndpointCtx;
use crate::reverse::{ProtocolDissection, be_u16, be_u32};

pub(crate) mod dccp;
pub(crate) mod sctp;
pub(crate) mod tcp;
pub(crate) mod udp;
pub(crate) mod udplite;

pub(crate) use dccp::dissect_dccp_packet;
pub(crate) use udplite::dissect_udplite_packet;

/// Attempts L7 dissection over a universal L4 carrier (`sctp`, `dccp`, `udplite`), trying
/// `ep_ctx` directly first and swapped `(src_ip, dst_ip)` as peer-IP fallback.
pub(crate) fn dissect_l7_dual_ip(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    data_payload: &[u8],
    is_ipv6: bool,
    ep_ctx: L7EndpointCtx,
) -> Option<ProtocolDissection> {
    crate::reverse::l7::dissect_l7(transport, src_port, dst_port, data_payload, is_ipv6, ep_ctx)
        .or_else(|| {
            let swapped = L7EndpointCtx {
                src_ip: ep_ctx.dst_ip,
                dst_ip: ep_ctx.src_ip,
                ..ep_ctx
            };
            crate::reverse::l7::dissect_l7(
                transport,
                src_port,
                dst_port,
                data_payload,
                is_ipv6,
                swapped,
            )
        })
}

/// Dissects an RFC 9260 SCTP packet (`ip_proto == 132`), dispatching `DATA` chunks across
/// [`crate::reverse::l3::dissect_l3_over_l4`] and [`crate::reverse::l7::dissect_l7`] for native
/// SCTP (`ngap` PPID `60`, `s1ap` PPID `18`), SCTP-carried L3/L7 (`diameter` PPID `46`, HTTP/2
/// PPID `62`/`63`, `ldp`), and custom-PPID L7 payloads, falling back to raw `sctp` chunks.
pub(crate) fn dissect_sctp_packet(
    bytes: &[u8],
    is_ipv6: bool,
    ep_ctx: L7EndpointCtx,
    l4: &mut L4Modifiers,
    seq_out: &mut Option<u32>,
    l4_payload: &mut Vec<u8>,
) -> ProtocolDissection {
    if bytes.len() >= 12 {
        let wire_crc = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if wire_crc != 0 {
            let mut hdr_head = [0u8; 12];
            hdr_head[..8].copy_from_slice(&bytes[..8]);
            if crate::builders::l4::crc32c(&[&hdr_head, &bytes[12..]]) != wire_crc {
                l4.bad_checksum = true;
            }
        }
    }
    if bytes.len() >= 16 {
        let src_port = be_u16(bytes, 0);
        let dst_port = be_u16(bytes, 2);
        let vtag = be_u32(bytes, 4);
        let chunk_type = bytes[12];
        let chunk_end = 12 + (be_u16(bytes, 14) as usize).clamp(4, bytes.len() - 12);
        let chunk_bytes = &bytes[12..chunk_end];
        if chunk_type == 0 && chunk_bytes.len() >= 16 {
            let tsn = be_u32(chunk_bytes, 4);
            let stream = be_u16(chunk_bytes, 8);
            let ssn = be_u16(chunk_bytes, 10);
            let ppid = be_u32(chunk_bytes, 12);
            let sctp_ep_ctx = L7EndpointCtx {
                sctp_ppid: (ppid != 0).then_some(ppid),
                ..ep_ctx
            };
            let data_payload = &chunk_bytes[16..];
            if !data_payload.is_empty()
                && let Some(mut dissection) = crate::reverse::l3::dissect_l3_over_l4(
                    TransportProto::Sctp,
                    src_port,
                    dst_port,
                    data_payload,
                    is_ipv6,
                    ep_ctx.src_ip,
                )
                .or_else(|| {
                    crate::reverse::l7::dissect_l7(
                        TransportProto::Sctp,
                        src_port,
                        dst_port,
                        data_payload,
                        is_ipv6,
                        sctp_ep_ctx,
                    )
                })
            {
                let native_sctp = crate::backend::is_native_sctp(&dissection.protocol);
                if native_sctp {
                    dissection.explicit_transport = None;
                    l4.transport = None;
                } else {
                    dissection.explicit_transport = Some(TransportProto::Sctp);
                    l4.transport = Some(TransportProto::Sctp);
                }
                l4.src_port = Some(src_port);
                l4.dst_port = Some(dst_port);
                l4.sctp_params = Some(SctpParams {
                    vtag: Some(vtag),
                    stream: (stream != 0).then_some(stream),
                    ssn: (ssn != 0).then_some(ssn),
                    ppid: (ppid != 0).then_some(ppid),
                    chunk: None,
                });
                if vtag == 0 {
                    dissection.tokens.push_str(" vtag 0");
                } else if vtag != 0x1234_5678 {
                    let _ = write!(dissection.tokens, " vtag 0x{vtag:08x}");
                }
                *seq_out = Some(tsn);
                *l4_payload = data_payload.to_vec();
                return dissection;
            }
            *seq_out = Some(tsn);
        }
    }
    sctp::dissect_sctp(bytes, l4, l4_payload)
}
