//! RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) Layer 2 wire builder.
//!
//! Standard: RTnet RTcfg (EtherType 0x9022).

use alloc::vec::Vec;

use crate::ast::RtcfgSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `rtcfg` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rtcfg` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rtcfg_frame(
    ctx: &WireContext<'_>,
    spec: &RtcfgSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = if let Some(rtdata) = &spec.rtdata {
        let mut buf = Vec::with_capacity(1 + rtdata.len() + payload_bytes.len());
        buf.push(DEFAULT_BODY[0]);
        buf.extend_from_slice(rtdata);
        buf
    } else {
        let mut buf = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        buf.extend_from_slice(DEFAULT_BODY);
        buf
    };
    let version = spec.version.unwrap_or(0) & 0x07;
    let msgtype = spec.msgtype.unwrap_or(1) & 0x1F;
    body[0] = (version << 5) | msgtype;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x9022,
        &body,
    ))
}
