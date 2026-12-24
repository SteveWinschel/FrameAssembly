//! Emerson Control Techniques ECMP (`ecmp`) wire payload builder.
//!
//! Standard: Emerson / Control Techniques ECMP (TCP/UDP 6160).

use alloc::vec::Vec;

use crate::ast::EcmpSpec;
use crate::builders::WireContext;

/// Builds an `ecmp` wire payload from `spec` and `payload_bytes`.
pub fn build_ecmp_payload(
    _ctx: &WireContext<'_>,
    spec: &EcmpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let dstscheme = spec.dstscheme.unwrap_or(0);
    let srcscheme = spec.srcscheme.unwrap_or(0);
    let txid = spec.txid.unwrap_or(0);
    let chunks = spec.chunks.unwrap_or(0) & 0x0f;
    let maxresp = spec.maxresp.unwrap_or(0) & 0x0fff;
    let command = spec.command.unwrap_or(0) & 0x7f;
    let isresponse = spec.isresponse.unwrap_or(false);
    let option = spec.option.unwrap_or(0);
    let attrcount = spec.attrcount.unwrap_or(0);
    let menu = spec.menu.unwrap_or(0);
    let param = spec.param.unwrap_or(0);
    let slot = spec.slot.unwrap_or(0);
    let linknum = spec.linknum.unwrap_or(0) & 0x7f;
    let has_addr_ext = menu != 0 || param != 0 || slot != 0;

    let mut body = Vec::with_capacity(17 + payload_bytes.len());
    body.push(linknum);
    body.push(0);
    body.push(0);
    body.push(u8::from(has_addr_ext));
    body.push(dstscheme);
    body.push(srcscheme);
    body.push(txid);
    let resp_word = (u16::from(chunks) << 12) | maxresp;
    body.extend_from_slice(&resp_word.to_be_bytes());
    body.push((u8::from(isresponse) << 7) | command);
    body.push(option);
    body.push(attrcount);

    if has_addr_ext {
        body.extend_from_slice(&menu.to_be_bytes());
        body.extend_from_slice(&param.to_be_bytes());
        body.push(slot);
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
