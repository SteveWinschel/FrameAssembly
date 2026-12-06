//! Layer 4 wire dissector for Lightweight User Datagram Protocol (UDP-Lite, RFC 3828).
//!
//! Parses the 8-byte RFC 3828 UDP-Lite header (`src_port`, `dst_port`, `coverage`, `checksum`)
//! carried in IP protocol `136`. Full-packet coverage (`cscov == 0`) with a non-empty payload
//! is promoted to [`crate::reverse::l7::dissect_l7`] under [`TransportProto::Udplite`], while
//! partial checksum coverage (`cscov != 0`), empty payloads, or unrecognized payloads remain
//! standalone `udplite` statements preserving explicit `coverage`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

use crate::ast::{L4Modifiers, Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, sd, sd_tp};

/// Dissects a raw IP protocol `136` (UDP-Lite) payload into a [`ProtocolDissection`].
///
/// Promotes payloads to Layer 7 dissection ONLY when `cscov == 0` and payload bytes are present;
/// otherwise emits a standalone `udplite` statement with non-zero `coverage` preserved.
pub(crate) fn dissect_udplite_packet(
    b: &[u8],
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    l4: &mut L4Modifiers,
    l4_payload_out: &mut Vec<u8>,
) -> ProtocolDissection {
    if b.len() < 8 {
        return sd(Protocol::Udplite, String::from("udplite"), b.to_vec());
    }
    let sport = be_u16(b, 0);
    let dport = be_u16(b, 2);
    let cscov = be_u16(b, 4);
    let data_payload = &b[8..];

    *l4_payload_out = data_payload.to_vec();
    l4.src_port = Some(sport);
    l4.dst_port = Some(dport);

    if cscov == 0
        && !data_payload.is_empty()
        && let Some(mut d) = crate::reverse::l4::dissect_l7_dual_ip(
            TransportProto::Udplite,
            sport,
            dport,
            data_payload,
            is_ipv6,
            src_ip,
            dst_ip,
        )
    {
        d.explicit_transport = Some(TransportProto::Udplite);
        l4.transport = Some(TransportProto::Udplite);
        return d;
    }

    let mut t = String::from("udplite");
    if cscov != 0 {
        let _ = write!(t, " coverage {cscov}");
    }
    sd_tp(Protocol::Udplite, t, data_payload.to_vec(), None)
}
