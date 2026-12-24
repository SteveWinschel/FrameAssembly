//! ZVT Kassenschnittstelle (German POS EFT) (`zvt`) Layer 7 wire payload builder.
//!
//! Standard: ZVT Protocol Specification v13.10 (Electronic Cash Terminal Interface).

use alloc::vec::Vec;

use crate::ast::ZvtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zvt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];

/// Default ZVT APDU data bytes (4 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Builds a `zvt` wire payload from `spec` and `payload_bytes`.
pub fn build_zvt_payload(_ctx: &WireContext<'_>, spec: &ZvtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == ZvtSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let length = spec
        .length
        .unwrap_or_else(|| u8::try_from(data.len()).unwrap_or(u8::MAX));
    let mut out = Vec::with_capacity(3 + data.len() + payload_bytes.len());
    out.push(spec.ccrc.unwrap_or(6));
    out.push(spec.aprc.unwrap_or(0));
    out.push(length);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
