//! X.25 over TCP (XOT) (`xot`) wire payload builder.
//!
//! Standard: RFC 1613 (TCP 1998).

use alloc::vec::Vec;

use crate::ast::XotSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xot` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x05, 0x10, 0x01, 0x13, 0x00, 0x00];

/// Builds an `xot` wire payload from `spec` and `payload_bytes`.
pub fn build_xot_payload(_ctx: &WireContext<'_>, spec: &XotSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == XotSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let pti = if spec.callreq {
        0x0b
    } else if spec.restartreq {
        0xfb
    } else if spec.clearreq {
        0x13
    } else {
        spec.pti.unwrap_or(0x13)
    };
    let extra = spec.x25data.as_deref().unwrap_or(&[]);
    let xotlen = spec.xotlen.unwrap_or((5 + extra.len()) as u16);

    let mut out = Vec::with_capacity(9 + extra.len() + payload_bytes.len());
    out.extend_from_slice(&spec.xotver.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&xotlen.to_be_bytes());
    out.push(spec.gfilgn.unwrap_or(0x10));
    out.push(spec.lcn.unwrap_or(1));
    out.push(pti);
    out.push(spec.cause.unwrap_or(0));
    out.push(spec.diag.unwrap_or(0));
    out.extend_from_slice(extra);
    out.extend_from_slice(payload_bytes);
    out
}
