//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation).

use alloc::vec::Vec;

use crate::ast::SimulcryptSpec;
use crate::builders::WireContext;

/// Default zero-modifier `simulcrypt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x03, 0x00, 0x01, 0x00, 0x05, 0x00, 0x0E, 0x00, 0x01, 0x01];

/// Default 1-byte TLV parameter value preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x01];

/// Builds a `simulcrypt` wire payload from `spec` and `payload_bytes`.
pub fn build_simulcrypt_payload(
    _ctx: &WireContext<'_>,
    spec: &SimulcryptSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SimulcryptSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let paramlen = spec
        .paramlen
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));
    let msglen = spec
        .msglen
        .unwrap_or_else(|| u16::try_from(4usize.saturating_add(data.len())).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(9 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(3));
    out.extend_from_slice(&spec.msgtype.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&msglen.to_be_bytes());
    out.extend_from_slice(&spec.paramtype.unwrap_or(0x000E).to_be_bytes());
    out.extend_from_slice(&paramlen.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
