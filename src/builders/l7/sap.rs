//! Session Announcement Protocol (SAP/SDP) (`sap`) wire payload builder.
//!
//! Standard: RFC 2974 / RFC 4566 (UDP `9875`).

use crate::ast::SapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{Ipv4Addr, Ipv6Addr};

/// Builds a `sap` wire payload from `spec` and `payload_bytes`.
pub fn build_sap_payload(
    _ctx: &WireContext<'_>,
    spec: &SapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x07;
    let is_v6 = spec.ipv6addr.unwrap_or(false);
    let deletion = spec.deletion.unwrap_or(false);
    let encrypted = spec.encrypted.unwrap_or(false);
    let compressed = spec.compressed.unwrap_or(false);
    let b0 = (version << 5)
        | (u8::from(is_v6) << 4)
        | (u8::from(deletion) << 2)
        | (u8::from(encrypted) << 1)
        | u8::from(compressed);
    let msgidhash = spec.msgidhash.unwrap_or(0x1234);
    let origin_v6 = spec
        .originip
        .and_then(|s| s.parse::<Ipv6Addr>().ok())
        .unwrap_or(Ipv6Addr::LOCALHOST);
    let origin_v4 = spec
        .originip
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    let origin_str = if is_v6 {
        alloc::string::ToString::to_string(&origin_v6)
    } else {
        alloc::string::ToString::to_string(&origin_v4)
    };
    let mime = spec.mimetype.unwrap_or("application/sdp");

    let sdp = if let Some(raw) = spec.sdp.filter(|s| !s.is_empty()) {
        alloc::string::String::from(raw)
    } else {
        let mut s = alloc::string::String::new();
        let ip_tag = if is_v6 { "IP6" } else { "IP4" };
        let _ = write!(
            s,
            "v=0\r\no=- 1 1 IN {ip_tag} {origin_str}\r\ns={}\r\nc=IN IP4 {}/32\r\nt=0 0\r\nm=audio {} RTP/AVP 96\r\na=rtpmap:{}\r\n",
            spec.sessionname.unwrap_or("Test Stream"),
            spec.groupip.unwrap_or("239.69.1.1"),
            spec.mediaport.unwrap_or(5004),
            spec.rtpmap.unwrap_or("96 L24/48000/2"),
        );
        s
    };

    let mut out = Vec::with_capacity(40 + mime.len() + sdp.len() + payload_bytes.len());
    out.push(b0);
    out.push(0x00); // auth length
    out.extend_from_slice(&msgidhash.to_be_bytes());
    if is_v6 {
        out.extend_from_slice(&origin_v6.octets());
    } else {
        out.extend_from_slice(&origin_v4.octets());
    }
    out.extend_from_slice(mime.as_bytes());
    out.push(0x00);
    out.extend_from_slice(sdp.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
