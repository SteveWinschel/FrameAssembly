//! Tor Link/OR Cell Protocol (v4+) (`tor`) Layer 7 wire payload builder.
//!
//! Standard: Tor Protocol Specification tor-spec.txt §3 (<https://spec.torproject.org/tor-spec/>).

use alloc::vec::Vec;

use crate::ast::TorSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tor` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x04];

/// Builds a `tor` wire payload from `spec` and `payload_bytes`.
pub fn build_tor_payload(_ctx: &WireContext<'_>, spec: &TorSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == TorSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let fallback_cell = spec.linkver.unwrap_or(4).to_be_bytes();
    let cellbody = spec.cellbody.as_deref().unwrap_or(&fallback_cell);
    let paylen = spec
        .paylen
        .unwrap_or_else(|| u16::try_from(cellbody.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(7 + cellbody.len() + payload_bytes.len());
    out.extend_from_slice(&spec.circid.unwrap_or(0).to_be_bytes());
    out.push(spec.command.unwrap_or(7));
    out.extend_from_slice(&paylen.to_be_bytes());
    out.extend_from_slice(cellbody);
    out.extend_from_slice(payload_bytes);
    out
}
