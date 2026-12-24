//! Apple Filing Protocol (AFP over DSI) (`afp`) wire payload builder.
//!
//! Standard: Apple Filing Protocol Specification v3.4 (over DSI TCP 548).

use alloc::vec::Vec;

use crate::ast::AfpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `afp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x10, 0x00,
];

/// Builds an `afp` wire payload from `spec` and `payload_bytes`.
pub fn build_afp_payload(_ctx: &WireContext<'_>, spec: &AfpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == AfpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let dsiflags = if spec.reply.unwrap_or(false) {
        1
    } else {
        spec.dsiflags.unwrap_or(0)
    };
    let dsicmd = spec.dsicmd.unwrap_or(2);
    let reqid = spec.reqid.unwrap_or(1);
    let erroff = spec.erroff.unwrap_or(0);
    let afpcmd = spec.afpcmd.unwrap_or(16);
    let afppad = spec.afppad.unwrap_or(0);
    let bitmap = spec.bitmap.unwrap_or(0);
    let volid = spec.volid.unwrap_or(0);
    let did = spec.did.unwrap_or(0);
    let fork = spec.fork.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let has_params = bitmap != 0 || volid != 0 || did != 0 || fork != 0;

    let mut afp = Vec::with_capacity(2 + if has_params { 10 } else { 0 } + bodyhex.len());
    afp.push(afpcmd);
    afp.push(afppad);
    if has_params {
        afp.extend_from_slice(&bitmap.to_be_bytes());
        afp.extend_from_slice(&volid.to_be_bytes());
        afp.extend_from_slice(&did.to_be_bytes());
        afp.extend_from_slice(&fork.to_be_bytes());
    }
    afp.extend_from_slice(bodyhex);

    let mut out = Vec::with_capacity(16 + afp.len() + payload_bytes.len());
    out.push(dsiflags);
    out.push(dsicmd);
    out.extend_from_slice(&reqid.to_be_bytes());
    out.extend_from_slice(&erroff.to_be_bytes());
    out.extend_from_slice(&(afp.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&afp);
    out.extend_from_slice(payload_bytes);
    out
}
