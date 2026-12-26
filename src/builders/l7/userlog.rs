//! H3C/Huawei UserLog Telemetry (`userlog`) Layer 7 wire payload builder.
//!
//! Standard: H3C/Huawei UserLog binary NAT/flow export (Wireshark packet-userlog.c).

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::UserlogSpec;
use crate::builders::WireContext;

/// Default zero-modifier `userlog` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 67-byte zero entry tail preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 67];

/// Builds a `userlog` wire payload from `spec` and `payload_bytes`.
pub fn build_userlog_payload(
    _ctx: &WireContext<'_>,
    spec: &UserlogSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UserlogSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let src = spec.srcip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let dst = spec.dstip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut out = Vec::with_capacity(19 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(1));
    out.push(spec.logtype.unwrap_or(1));
    out.extend_from_slice(&spec.count.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x08]);
    out.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    out.push(spec.proto.unwrap_or(0));
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
