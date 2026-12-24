//! AUTOSAR SOME/IP Service Discovery (`someipsd`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::SomeipsdSpec;
use crate::builders::WireContext;

/// Builds a `someipsd` (`0xFFFF8100`) UDP payload with optional IPv4 Endpoint Option.
pub fn build_someipsd_payload(
    _ctx: &WireContext<'_>,
    spec: &SomeipsdSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let entrytype = spec.entrytype.unwrap_or(0);
    let serviceid = spec.serviceid.unwrap_or(0x1234);
    let instanceid = spec.instanceid.unwrap_or(0xFFFF);
    let majorver = spec.majorver.unwrap_or(1);
    let ttl = spec.ttl.unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    let minorver = spec.minorver.unwrap_or(0xFFFF_FFFF);
    let flags = spec.flags.unwrap_or(0xC0);
    let has_opt = spec.endpointip.is_some();
    let opts_len: u32 = if has_opt { 12 } else { 0 };
    let sd_len = 4 + 4 + 16 + 4 + (opts_len as usize);
    let someip_len = (8 + sd_len) as u32;

    let mut out = Vec::with_capacity(16 + sd_len + payload_bytes.len());
    out.extend_from_slice(&0xFFFF_8100u32.to_be_bytes());
    out.extend_from_slice(&someip_len.to_be_bytes());
    out.extend_from_slice(&0x0001_0001u32.to_be_bytes()); // Client/Session ID
    out.extend_from_slice(&[0x01, 0x01, 0x02, 0x00]); // ProtoVer=1, IfVer=1, MsgType=Notification, RC=0
    out.extend_from_slice(&[flags, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&16u32.to_be_bytes()); // Entries Array Length
    out.extend_from_slice(&[entrytype, 0x00, 0x00, if has_opt { 0x10 } else { 0x00 }]);
    out.extend_from_slice(&serviceid.to_be_bytes());
    out.extend_from_slice(&instanceid.to_be_bytes());
    out.push(majorver);
    out.extend_from_slice(&ttl.to_be_bytes()[1..4]);
    out.extend_from_slice(&minorver.to_be_bytes());
    out.extend_from_slice(&opts_len.to_be_bytes());
    if let Some(ip) = spec.endpointip {
        out.extend_from_slice(&9u16.to_be_bytes()); // option length
        out.extend_from_slice(&[0x04, 0x00]); // IPv4 Endpoint Option
        out.extend_from_slice(&ip.octets());
        out.extend_from_slice(&[0x00, 17]); // reserved + UDP
        out.extend_from_slice(&spec.endpointport.unwrap_or(30509).to_be_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}
