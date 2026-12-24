//! Trapeze Access Point Access Protocol (TAPA) (`tapa`) wire payload builder.
//!
//! Standard: Trapeze Networks / Juniper Mobility TAPA (UDP 5000).

use alloc::vec::Vec;

use crate::ast::TapaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tapa` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `tapa` wire payload from `spec` and `payload_bytes`.
pub fn build_tapa_payload(
    _ctx: &WireContext<'_>,
    spec: &TapaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TapaSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tapatype = if spec.discover.unwrap_or(false) {
        1
    } else {
        spec.tapatype.unwrap_or(1)
    };
    let default_zeroes = [0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00];
    let mut zeroes = default_zeroes;
    if let Some(ref z) = spec.zeroes {
        let n = z.len().min(8);
        zeroes[..n].copy_from_slice(&z[..n]);
    }
    let default_body = [0u8; 6];
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&default_body);

    let mut out = Vec::with_capacity(26 + bodyhex.len() + payload_bytes.len());
    out.push(((spec.tapaver.unwrap_or(0) & 0x0F) << 4) | (spec.tapafive.unwrap_or(0) & 0x0F));
    out.push(tapatype);
    out.extend_from_slice(&zeroes);
    out.extend_from_slice(&spec.tdstmac.unwrap_or([0; 6]));
    out.extend_from_slice(&spec.tsrcmac.unwrap_or([0; 6]));
    out.extend_from_slice(&spec.tapaseq.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.tapalen.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
