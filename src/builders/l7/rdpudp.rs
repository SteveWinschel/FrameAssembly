//! UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`) wire payload builder.
//!
//! Standard: MS-RDPEUDP (Microsoft RDP UDP Transport, UDP 3389).

use alloc::vec::Vec;

use crate::ast::RdpudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rdpudp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `rdpudp` wire payload from `spec` and `payload_bytes`.
pub fn build_rdpudp_payload(
    _ctx: &WireContext<'_>,
    spec: &RdpudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RdpudpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut uflags = spec.uflags.unwrap_or(1);
    if spec.synlossy.unwrap_or(false) {
        uflags |= 0x0040;
    }
    if spec.fec.unwrap_or(false) {
        uflags |= 0x0200;
    }
    let receivewin = spec.receivewin.unwrap_or(0);
    let sninitial = spec.sninitial.unwrap_or(0);
    let mtu = spec.mtu.unwrap_or(0);
    let downstreammtu = spec.downstreammtu.unwrap_or(0);
    let version = spec.version.unwrap_or(1);
    let cookiehash = spec.cookiehash.as_deref().unwrap_or(&[]);
    let default_body = [0u8; 16];
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&default_body);

    let has_ext = receivewin != 0
        || sninitial != 0
        || mtu != 0
        || downstreammtu != 0
        || version != 1
        || !cookiehash.is_empty();

    let mut out = Vec::with_capacity(24 + cookiehash.len() + bodyhex.len() + payload_bytes.len());
    out.extend_from_slice(&spec.snsourceack.unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&uflags.to_be_bytes());
    if has_ext {
        out.extend_from_slice(&sninitial.to_be_bytes());
        out.extend_from_slice(&receivewin.to_be_bytes());
        out.extend_from_slice(&mtu.to_be_bytes());
        out.extend_from_slice(&downstreammtu.to_be_bytes());
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&(cookiehash.len() as u16).to_be_bytes());
        out.extend_from_slice(cookiehash);
    }
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
