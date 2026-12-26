//! 29West LBM Topic Resolution (`lbmr`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LbmrSpec;
use crate::builders::WireContext;

/// Builds an `lbmr` wire payload from `spec` and `payload_bytes`.
pub fn build_lbmr_payload(
    _ctx: &WireContext<'_>,
    spec: &LbmrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(0) & 0x0F;
    let opts = spec.opts.unwrap_or(false);
    let tqrs = spec.tqrs.unwrap_or(0);
    let tirs = spec.tirs.unwrap_or(0);
    let qqrs = spec.qqrs.unwrap_or(0);
    let qirs = spec.qirs.unwrap_or(0);
    let has_tail = spec.topic.is_some() || spec.sessionid.is_some() || spec.txport.is_some();

    let mut out = Vec::with_capacity(if has_tail { 32 } else { 8 } + payload_bytes.len());
    out.push((version << 4) | msgtype);
    out.push(if opts { 0x80 } else { 0x00 });
    out.push(tqrs);
    out.extend_from_slice(&tirs.to_be_bytes());
    out.push(qqrs);
    out.extend_from_slice(&qirs.to_be_bytes());
    if has_tail {
        out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.txport.unwrap_or(0).to_be_bytes());
        let topic = spec
            .topic
            .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
        let tbytes = topic.as_deref().map_or(&[][..], str::as_bytes);
        let tlen = tbytes.len().min(255);
        out.push(u8::try_from(tlen).unwrap_or(255));
        out.extend_from_slice(&tbytes[..tlen]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
