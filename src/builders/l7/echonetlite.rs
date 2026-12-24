//! ECHONET Lite Smart Home/Energy (`echonetlite`) Layer 7 wire payload builder.
//!
//! Standard: ECHONET Lite Specification v1.14 (<https://echonet.jp/spec_v114_lite_en/>).

use alloc::vec::Vec;

use crate::ast::EchonetliteSpec;
use crate::builders::WireContext;

/// Default source ECHONET object (`05FF01`, controller).
pub(crate) const DEFAULT_SEOJ: &[u8] = &[0x05, 0xFF, 0x01];
/// Default destination ECHONET object (`0EF001`, node profile).
pub(crate) const DEFAULT_DEOJ: &[u8] = &[0x0E, 0xF0, 0x01];

/// Builds an `echonetlite` wire payload from `spec` and `payload_bytes`.
pub fn build_echonetlite_payload(
    _ctx: &WireContext<'_>,
    spec: &EchonetliteSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut seoj = [0x05u8, 0xFF, 0x01];
    if let Some(s) = spec.seoj.as_deref()
        && s.len() == 3
    {
        seoj.copy_from_slice(s);
    }
    let mut deoj = [0x0Eu8, 0xF0, 0x01];
    if let Some(d) = spec.deoj.as_deref()
        && d.len() == 3
    {
        deoj.copy_from_slice(d);
    }
    let edt = spec.edt.as_deref().unwrap_or(&[]);
    let pdc = spec
        .pdc
        .unwrap_or_else(|| u8::try_from(edt.len()).unwrap_or(255));

    let mut out = Vec::with_capacity(14 + edt.len() + payload_bytes.len());
    out.push(spec.ehd1.unwrap_or(0x10));
    out.push(spec.ehd2.unwrap_or(0x81));
    out.extend_from_slice(&spec.tid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&seoj);
    out.extend_from_slice(&deoj);
    out.push(spec.esv.unwrap_or(0x62));
    out.push(spec.opc.unwrap_or(1));
    out.push(spec.epc.unwrap_or(0x80));
    out.push(pdc);
    out.extend_from_slice(edt);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
