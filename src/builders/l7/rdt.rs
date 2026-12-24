//! Real Data Transport (RDT) (`rdt`) wire payload builder.
//!
//! Standard: RealNetworks RDT Protocol (UDP 6970).

use alloc::vec::Vec;

use crate::ast::RdtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rdt` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `rdt` wire payload from `spec` and `payload_bytes`.
pub fn build_rdt_payload(_ctx: &WireContext<'_>, spec: &RdtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == RdtSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let flags1 = (u8::from(spec.lengthincl.unwrap_or(false)) << 7)
        | (u8::from(spec.needreliable.unwrap_or(false)) << 6)
        | ((spec.streamid.unwrap_or(0) & 0x1F) << 1)
        | u8::from(spec.isreliable.unwrap_or(false));
    let flags2 = (u8::from(spec.backtoback.unwrap_or(false)) << 7)
        | (u8::from(spec.slowdata.unwrap_or(false)) << 6)
        | (spec.asmrule.unwrap_or(0) & 0x3F);
    let rdtseq = spec.rdtseq.unwrap_or(1);
    let timestamp = spec.timestamp.unwrap_or(0);
    let default_body = [0u8; 6];
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&default_body);

    let mut out = Vec::with_capacity(8 + bodyhex.len() + payload_bytes.len());
    out.push(flags1);
    out.push(flags2);
    out.extend_from_slice(&rdtseq.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
