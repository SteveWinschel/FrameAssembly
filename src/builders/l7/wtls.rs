//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) Layer 7 wire payload builder.
//!
//! Standard: OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203).

use alloc::vec::Vec;

use crate::ast::WtlsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `wtls` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];

/// Default 4-byte zero WTLS payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Builds a `wtls` wire payload from `spec` and `payload_bytes`.
pub fn build_wtls_payload(
    _ctx: &WireContext<'_>,
    spec: &WtlsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == WtlsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let rectype = spec.rectype.unwrap_or(1) & 0x0F;
    let raw_flags = spec.flags.unwrap_or(0);
    let has_seq = spec.recseq.is_some();
    let has_cipher = spec.reccipher.is_some();
    let flags_hi = (raw_flags & 0xF0)
        | if has_seq && spec.flags.is_none() {
            0x40
        } else {
            0
        }
        | if has_cipher && spec.flags.is_none() {
            0x20
        } else {
            0
        };
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let reclen = spec
        .reclength
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.push(flags_hi | rectype);
    if has_seq || (flags_hi & 0x40) != 0 {
        out.extend_from_slice(&spec.recseq.unwrap_or(0).to_be_bytes());
    }
    if has_cipher || (flags_hi & 0x20) != 0 {
        out.push(spec.reccipher.unwrap_or(0));
    }
    out.extend_from_slice(&reclen.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
