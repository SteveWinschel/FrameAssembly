//! RFC 9298 / RFC 9484 / RFC 9297 MASQUE (`masque`) wire payload builder.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{MasqueSpec, TransportProto};
use crate::builders::WireContext;

/// Builds a `masque` CONNECT-UDP/IP HTTP request (TCP) or RFC 9297 HTTP Datagram capsule (UDP).
pub fn build_masque_payload(
    ctx: &WireContext<'_>,
    spec: &MasqueSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if ctx.transport == Some(TransportProto::Udp) {
        let mut out = Vec::with_capacity(12 + payload_bytes.len());
        super::bhttp::push_varint(&mut out, spec.contextid.unwrap_or(0));
        out.push(spec.capsule.unwrap_or(0));
        out.extend_from_slice(payload_bytes);
        return out;
    }
    let mode = if spec.mode.is_some_and(|m| m.eq_ignore_ascii_case("ip")) {
        "ip"
    } else {
        "udp"
    };
    let target = spec.target.unwrap_or("192.0.2.1");
    let targetport = spec.targetport.unwrap_or(443);
    let hosthdr = spec.hosthdr.unwrap_or("proxy.example");
    let mut head = String::new();
    let _ = write!(
        head,
        "CONNECT /.well-known/masque/{mode}/{target}/{targetport}/ HTTP/1.1\r\nHost: {hosthdr}\r\nUpgrade: connect-{mode}\r\nConnection: Upgrade\r\nCapsule-Protocol: ?1\r\n\r\n"
    );
    let mut out = Vec::with_capacity(head.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
