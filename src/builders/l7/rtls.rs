//! Aruba Real-Time Location System (RTLS) (`rtls`) Layer 7 wire payload builder.
//!
//! Standard: Aruba/HPE RTLS Server Protocol Specification (v2/v3).

use alloc::vec::Vec;

use crate::ast::RtlsSpec;
use crate::builders::WireContext;

/// Default reporting Access Point MAC address.
pub(crate) const DEFAULT_AP_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
/// Default 32-byte sub-message report buffer.
pub(crate) const DEFAULT_DATA: [u8; 32] = [0x00; 32];
/// Default 20-byte HMAC-SHA1 signature placeholder.
pub(crate) const DEFAULT_SIGNATURE: [u8; 20] = [0x00; 20];

/// Builds a `rtls` wire payload from `spec` and `payload_bytes`.
pub fn build_rtls_payload(
    _ctx: &WireContext<'_>,
    spec: &RtlsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref();
    let datalen = spec
        .datalen
        .unwrap_or_else(|| data.map_or(0, |d| d.len().min(u16::MAX as usize) as u16));
    let data_bytes = data.unwrap_or(&DEFAULT_DATA);
    let mut sig = DEFAULT_SIGNATURE;
    if let Some(s) = spec.signature.as_deref() {
        let n = s.len().min(20);
        sig[..n].copy_from_slice(&s[..n]);
    }
    let mut body = Vec::with_capacity(16 + data_bytes.len() + 20 + payload_bytes.len());
    body.extend_from_slice(&spec.msgtype.unwrap_or(0x0014).to_be_bytes());
    body.extend_from_slice(&spec.msgid.unwrap_or(1).to_be_bytes());
    body.push(spec.vermaj.unwrap_or(2));
    body.push(spec.vermin.unwrap_or(0));
    body.extend_from_slice(&datalen.to_be_bytes());
    body.extend_from_slice(&spec.apmac.unwrap_or(DEFAULT_AP_MAC));
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(data_bytes);
    body.extend_from_slice(&sig);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
