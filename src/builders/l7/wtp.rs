//! WAP Wireless Transaction Protocol (`wtp`) wire payload builder.
//!
//! Standard: WAP-224-WTP.

use crate::ast::WtpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `wtp` wire payload from `spec` and `payload_bytes`.
pub fn build_wtp_payload(
    _ctx: &WireContext<'_>,
    spec: &WtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut pdu = 1u8;
    if spec.invoke {
        pdu = 1;
    }
    if spec.result {
        pdu = 2;
    }
    if spec.ackpdu {
        pdu = 3;
    }
    if spec.abort {
        pdu = 4;
    }
    let con = u8::from(spec.r#continue);
    let gtr = u8::from(spec.gtr || (pdu == 1 && !spec.ttr && !spec.rid && !spec.r#continue));
    let ttr = u8::from(spec.ttr || (pdu == 1 && !spec.gtr && !spec.rid && !spec.r#continue));
    let rid = u8::from(spec.rid);
    let b0 = (con << 7) | ((pdu & 0x0F) << 3) | (gtr << 2) | (ttr << 1) | rid;
    let tid = spec.tid.unwrap_or(1) & 0x7FFF;

    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(b0);
    body.extend_from_slice(&tid.to_be_bytes());
    if pdu == 1 {
        body.push(spec.tcl.unwrap_or(0));
        let uri = spec.wspuri.unwrap_or("/");
        let ulen = uri.len().min(255);
        body.push(0x40);
        body.push(ulen as u8);
        body.extend_from_slice(&uri.as_bytes()[..ulen]);
    } else if pdu == 4 {
        body.push(spec.abortreason.unwrap_or(0));
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
