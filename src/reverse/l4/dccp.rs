//! Layer 4 wire dissector for Datagram Congestion Control Protocol (DCCP, RFC 4340).
//!
//! Parses RFC 4340 DCCP headers (IP protocol `33`), extracting extended (`X=1`) 48-bit sequence
//! numbers, short (`X=0`) 24-bit sequence numbers, packet type discriminants (`0..=9`), `ccval`,
//! `cscov`, type-specific subheaders (`servicecode`, `acknum`, `resetcode`), and trailing data.
//! Stateless canonical `DCCP-Data` headers (`pkt_type == 2`, `X == 1`, `DataOffset == 16`,
//! `ccval == 0`, `cscov == 0`, `seq <= u32::MAX`) with non-empty payload are promoted to
//! [`crate::reverse::l7::dissect_l7`] under [`TransportProto::Dccp`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{DccpType, L4Modifiers, Protocol, TransportProto};
use crate::reverse::l7::L7EndpointCtx;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, sd, sd_tp};

/// Default DCCP initial sequence number elided when equal on the wire.
const DEFAULT_DCCP_SEQ: u64 = 1000;

/// Extracts a 48-bit DCCP extended sequence or acknowledgement number from a 6-byte big-endian slice.
fn read_be_u48(buf: &[u8]) -> Option<u64> {
    let hi = u64::from(u16::from_be_bytes([*buf.first()?, *buf.get(1)?]));
    let lo = u64::from(u32::from_be_bytes([
        *buf.get(2)?,
        *buf.get(3)?,
        *buf.get(4)?,
        *buf.get(5)?,
    ]));
    Some((hi << 32) | lo)
}

/// Dissects a raw IP protocol `33` (DCCP) payload into a [`ProtocolDissection`].
///
/// Promotes canonical stateless `DCCP-Data` carriers (`Type=2`, `X=1`, 16-byte header, `CCVal=0`,
/// `CsCov=0`, `seq <= u32::MAX`, non-empty payload) to L7 dissection when recognized, falling
/// back to standalone `dccp` emission with explicit modifiers otherwise.
pub(crate) fn dissect_dccp_packet(
    b: &[u8],
    is_ipv6: bool,
    ep_ctx: L7EndpointCtx,
    l4: &mut L4Modifiers,
    seq_out: &mut Option<u32>,
    l4_payload_out: &mut Vec<u8>,
) -> ProtocolDissection {
    if b.len() < 12 {
        return sd(Protocol::Dccp, String::from("dccp"), b.to_vec());
    }
    let sport = be_u16(b, 0);
    let dport = be_u16(b, 2);
    let doff_words = b[4];
    let hdr_bytes = usize::from(doff_words) * 4;
    let ccval = b[5] >> 4;
    let cscov = b[5] & 0x0F;
    let wire_csum = be_u16(b, 6);
    let type_code = (b[8] >> 1) & 0x0F;
    let x_bit = b[8] & 0x01;
    let min_gen_hdr = if x_bit == 1 { 16 } else { 12 };

    if hdr_bytes < min_gen_hdr || hdr_bytes > b.len() {
        return sd(Protocol::Dccp, String::from("dccp"), b.to_vec());
    }

    if wire_csum != 0
        && let (Some(sip), Some(dip)) = (ep_ctx.src_ip, ep_ctx.dst_ip)
        && sip.is_ipv4() == dip.is_ipv4()
    {
        let cov_len = if cscov == 0 {
            b.len()
        } else {
            hdr_bytes
                .saturating_add((usize::from(cscov) - 1) * 4)
                .min(b.len())
        };
        let raw_sum = crate::packet::l4_pseudo_checksum(
            sip,
            dip,
            crate::builders::l4::DCCP_IP_PROTO,
            b.len(),
            &[&b[..6], &[0, 0], &b[8..cov_len]],
        );
        let expected = if raw_sum == 0 { 0xFFFF } else { raw_sum };
        if wire_csum != expected {
            l4.bad_checksum = true;
        }
    }

    let seq = if x_bit == 1 {
        read_be_u48(b.get(10..16).unwrap_or(&[])).unwrap_or(0)
    } else {
        (u64::from(b[9]) << 16) | u64::from(be_u16(b, 10))
    };

    let pkt_type = DccpType::from_code(type_code);
    let extra = &b[min_gen_hdr..hdr_bytes];
    let ack_len = if x_bit == 1 { 8 } else { 4 };

    let mut ack_num: Option<u64> = None;
    let mut service_code: Option<u32> = None;
    let mut reset_code: Option<u8> = None;

    match pkt_type {
        Some(DccpType::Request) => {
            if extra.len() >= 4 {
                service_code = Some(be_u32(extra, 0));
            }
        }
        Some(DccpType::Response) => {
            if x_bit == 1 && extra.len() >= 8 {
                ack_num = read_be_u48(&extra[2..8]);
            } else if x_bit == 0 && extra.len() >= 4 {
                ack_num = Some(
                    (u64::from(extra[1]) << 16)
                        | u64::from(u16::from_be_bytes([extra[2], extra[3]])),
                );
            }
            if extra.len() >= ack_len + 4 {
                service_code = Some(be_u32(extra, ack_len));
            }
        }
        Some(
            DccpType::Ack
            | DccpType::DataAck
            | DccpType::CloseReq
            | DccpType::Close
            | DccpType::Sync
            | DccpType::SyncAck,
        ) => {
            if x_bit == 1 && extra.len() >= 8 {
                ack_num = read_be_u48(&extra[2..8]);
            } else if x_bit == 0 && extra.len() >= 4 {
                ack_num = Some(
                    (u64::from(extra[1]) << 16)
                        | u64::from(u16::from_be_bytes([extra[2], extra[3]])),
                );
            }
        }
        Some(DccpType::Reset) => {
            if x_bit == 1 && extra.len() >= 8 {
                ack_num = read_be_u48(&extra[2..8]);
            } else if x_bit == 0 && extra.len() >= 4 {
                ack_num = Some(
                    (u64::from(extra[1]) << 16)
                        | u64::from(u16::from_be_bytes([extra[2], extra[3]])),
                );
            }
            if let Some(&rc) = extra.get(ack_len) {
                reset_code = Some(rc);
            }
        }
        Some(DccpType::Data) | None => {}
    }

    let data_payload = &b[hdr_bytes..];
    *l4_payload_out = data_payload.to_vec();
    l4.src_port = Some(sport);
    l4.dst_port = Some(dport);

    // Promote to L7 ONLY for canonical stateless DCCP-Data carrier headers with non-empty payload.
    if pkt_type == Some(DccpType::Data)
        && x_bit == 1
        && hdr_bytes == 16
        && ccval == 0
        && cscov == 0
        && seq <= u64::from(u32::MAX)
        && !data_payload.is_empty()
        && let Some(mut d) = crate::reverse::l4::dissect_l7_dual_ip(
            TransportProto::Dccp,
            sport,
            dport,
            data_payload,
            is_ipv6,
            ep_ctx,
        )
    {
        d.explicit_transport = Some(TransportProto::Dccp);
        l4.transport = Some(TransportProto::Dccp);
        *seq_out = Some(seq as u32);
        return d;
    }

    let mut t = String::from("dccp");
    if let Some(pt) = pkt_type
        && pt != DccpType::Request
    {
        let _ = write!(t, " {}", pt.keyword());
    }
    if let Some(sc) = service_code
        && sc != 0
    {
        let _ = write!(t, " servicecode {sc}");
    }
    if seq != DEFAULT_DCCP_SEQ {
        let _ = write!(t, " seq {seq}");
    }
    if let Some(ack) = ack_num
        && ack != 0
    {
        let _ = write!(t, " acknum {ack}");
    }
    if ccval != 0 {
        let _ = write!(t, " ccval {ccval}");
    }
    if cscov != 0 {
        let _ = write!(t, " cscov {cscov}");
    }
    if let Some(rc) = reset_code
        && rc != 0
    {
        let _ = write!(t, " resetcode {rc}");
    }

    sd_tp(Protocol::Dccp, t, data_payload.to_vec(), None)
}
