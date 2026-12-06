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
use core::net::IpAddr;

use crate::ast::{L4Modifiers, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, be_u32};

pub(crate) mod dccp;
pub(crate) mod sctp;
pub(crate) mod tcp;
pub(crate) mod udp;
pub(crate) mod udplite;

pub(crate) use dccp::dissect_dccp_packet;
pub(crate) use udplite::dissect_udplite_packet;

/// Attempts L7 dissection over a universal L4 carrier (`sctp`, `dccp`, `udplite`), trying
/// `src_ip` first and `dst_ip` as peer-IP fallback for protocols whose AST encodes peer addrs.
pub(crate) fn dissect_l7_dual_ip(
    transport: TransportProto,
    sp: u16,
    dp: u16,
    data_payload: &[u8],
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    crate::reverse::l7::dissect_l7(transport, sp, dp, data_payload, is_ipv6, src_ip)
        .or_else(|| crate::reverse::l7::dissect_l7(transport, sp, dp, data_payload, is_ipv6, dst_ip))
}

/// Dissects an RFC 9260 SCTP packet (`ip_proto == 132`), dispatching `DATA` chunks across
/// [`crate::reverse::l3::dissect_l3_over_l4`] and [`crate::reverse::l7::dissect_l7`] for native
/// SCTP (`ngap` PPID `60`, `s1ap` PPID `18`), SCTP-carried L3/L7 (`diameter` PPID `46`, HTTP/2
/// PPID `62`/`63`, `ldp`), and custom-PPID L7 payloads, falling back to raw `sctp` chunks.
pub(crate) fn dissect_sctp_packet(
    b: &[u8],
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    l4: &mut L4Modifiers,
    seq_out: &mut Option<u32>,
    l4_payload: &mut Vec<u8>,
) -> ProtocolDissection {
    if b.len() >= 16 {
        let sp = be_u16(b, 0);
        let dp = be_u16(b, 2);
        let ct = b[12];
        let chunk_end = 12 + (be_u16(b, 14) as usize).clamp(4, b.len() - 12);
        let cb = &b[12..chunk_end];
        if ct == 0 && cb.len() >= 16 {
            let tsn = be_u32(cb, 4);
            let _stream = be_u16(cb, 8);
            let _ssn = be_u16(cb, 10);
            let _ppid = be_u32(cb, 12);
            let data_payload = &cb[16..];
            if !data_payload.is_empty()
                && let Some(mut d) = crate::reverse::l3::dissect_l3_over_l4(
                    TransportProto::Sctp,
                    sp,
                    dp,
                    data_payload,
                    is_ipv6,
                    src_ip,
                )
                .or_else(|| {
                    crate::reverse::l7::dissect_l7(
                        TransportProto::Sctp,
                        sp,
                        dp,
                        data_payload,
                        is_ipv6,
                        dst_ip,
                    )
                })
            {
                let native_sctp = crate::backend::is_native_sctp(&d.protocol);
                if native_sctp {
                    d.explicit_transport = None;
                    l4.transport = None;
                } else {
                    d.explicit_transport = Some(TransportProto::Sctp);
                    l4.transport = Some(TransportProto::Sctp);
                }
                l4.src_port = Some(sp);
                l4.dst_port = Some(dp);
                l4.sctp_params = None;
                *seq_out = Some(tsn);
                *l4_payload = data_payload.to_vec();
                return d;
            }
        }
    }
    sctp::dissect_sctp(b, l4, l4_payload)
}
