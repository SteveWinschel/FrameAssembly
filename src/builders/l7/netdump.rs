//! Linux Netdump Protocol (`netdump`) Layer 7 wire payload builder.
//!
//! Standard: Red Hat Linux Netdump Crash Dump Protocol (UDP 6666).

use alloc::vec::Vec;

use crate::ast::NetdumpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `netdump` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 64-bit Netdump magic number.
const DEFAULT_MAGIC: u64 = 0x1122_3344_5566_7788;

/// Builds a `netdump` wire payload from `spec` and `payload_bytes`.
pub fn build_netdump_payload(
    _ctx: &WireContext<'_>,
    spec: &NetdumpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NetdumpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.extend_from_slice(&spec.magic.unwrap_or(DEFAULT_MAGIC).to_be_bytes());
    out.extend_from_slice(&spec.seqnr.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.command.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.fromval.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.toval.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.code.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.info.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
