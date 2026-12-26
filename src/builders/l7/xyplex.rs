//! Xyplex Terminal Server Protocol (`xyplex`) Layer 7 wire payload builder.
//!
//! Standard: Xyplex UDP 173 (Wireshark packet-xyplex.c).

use alloc::vec::Vec;

use crate::ast::XyplexSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xyplex` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 6-byte zero Xyplex payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 6];

/// Builds a `xyplex` wire payload from `spec` and `payload_bytes`.
pub fn build_xyplex_payload(
    _ctx: &WireContext<'_>,
    spec: &XyplexSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == XyplexSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(10 + data.len() + payload_bytes.len());
    out.push(spec.r#type.unwrap_or(1));
    out.push(spec.pad.unwrap_or(0));
    out.extend_from_slice(&spec.serverport.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.returnport.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.reserved.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.reply.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
