//! YAMI4 Messaging Protocol (`yami`) Layer 7 wire payload builder.
//!
//! Standard: YAMI4 Core Messaging Specification (inspirel.com/yami4).

use alloc::vec::Vec;

use crate::ast::YamiSpec;
use crate::builders::WireContext;

/// Default zero-modifier `yami` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 8-byte zero YAMI4 frame header+payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Builds a `yami` wire payload from `spec` and `payload_bytes`.
pub fn build_yami_payload(
    _ctx: &WireContext<'_>,
    spec: &YamiSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == YamiSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let hdrsize = spec.hdrsize.unwrap_or(4);
    let paylen = spec.paylen.unwrap_or_else(|| {
        u32::try_from(
            data.len()
                .saturating_sub(usize::try_from(hdrsize).unwrap_or(0)),
        )
        .unwrap_or(u32::MAX)
    });

    let mut out = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.msgid.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.framenum.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&hdrsize.to_le_bytes());
    out.extend_from_slice(&paylen.to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
