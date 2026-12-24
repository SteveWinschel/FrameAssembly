//! User Datagram Protocol (UDP, RFC 768) Layer 4 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 768 User Datagram
//! Protocol (`udp`, IP protocol `17`) headers in FrameAssembly. It slices the 8-byte UDP transport
//! header to extract source and destination ports (`srcport`, `dstport`) and exposes the inner
//! datagram payload slice for Layer 3-over-UDP, Layer 7, or raw `udp` decompilation.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::{L4Modifiers, Protocol};
use crate::reverse::{ProtocolDissection, be_u16, sd};

/// Slices an 8-byte UDP header from `ip_body`, populating `l4.src_port`, `l4.dst_port`,
/// `l4.no_checksum`, `l4.bad_checksum`, and `l4_payload`, and returning
/// `Some((src_port, dst_port, is_tx_offload))`.
pub(crate) fn dissect_udp_header(
    ip_body: &[u8],
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    is_truncated: bool,
    l4: &mut L4Modifiers,
    l4_payload: &mut Vec<u8>,
) -> Option<(u16, u16, bool)> {
    if ip_body.len() < 8 {
        return None;
    }
    let (sp, dp, ap) = (be_u16(ip_body, 0), be_u16(ip_body, 2), &ip_body[8..]);
    let mut is_tx_offload = false;
    let wire_csum = be_u16(ip_body, 6);
    if wire_csum == 0 {
        l4.no_checksum = true;
    } else if !is_truncated
        && let (Some(sip), Some(dip)) = (src_ip, dst_ip)
        && sip.is_ipv4() == dip.is_ipv4()
    {
        let udp_len = (be_u16(ip_body, 4) as usize).clamp(8, ip_body.len());
        let partial_seed = !crate::packet::l4_pseudo_checksum(sip, dip, 17, udp_len, &[]);
        let expected_seed = if partial_seed == 0 {
            0xFFFF
        } else {
            partial_seed
        };
        if wire_csum == expected_seed {
            is_tx_offload = true;
        } else {
            let raw_sum = crate::packet::l4_pseudo_checksum(
                sip,
                dip,
                17,
                udp_len,
                &[&ip_body[..6], &[0, 0], &ip_body[8..udp_len]],
            );
            let expected = if raw_sum == 0 { 0xFFFF } else { raw_sum };
            if wire_csum != expected {
                l4.bad_checksum = true;
            }
        }
    }
    *l4_payload = ap.to_vec();
    (l4.src_port, l4.dst_port) = (Some(sp), Some(dp));
    Some((sp, dp, is_tx_offload))
}

/// Constructs a raw `udp` [`ProtocolDissection`] preserving `payload` as residual payload bytes.
pub(crate) fn dissect_udp(payload: &[u8]) -> ProtocolDissection {
    sd(Protocol::Udp, String::from("udp"), payload.to_vec())
}
