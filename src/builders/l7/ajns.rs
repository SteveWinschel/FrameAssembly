//! AllJoyn Name Service Protocol (`ajns`) Layer 7 wire payload builder.
//!
//! Standard: AllJoyn Name Service v0/v1 (UDP/TCP 9956).

use alloc::vec::Vec;

use crate::ast::AjnsSpec;
use crate::builders::WireContext;

/// Builds an `ajns` wire payload from `spec` and `payload_bytes`.
pub fn build_ajns_payload(
    _ctx: &WireContext<'_>,
    spec: &AjnsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_isat = spec.busname.is_some() || spec.guid.is_some() || spec.nsport.is_some();
    let sendver = spec.sendver.unwrap_or(0) & 0x0F;
    let msgver = spec.msgver.unwrap_or(0) & 0x0F;
    let ver_byte = (sendver << 4) | msgver;
    let questions = spec.questions.unwrap_or(0);
    let answers = spec.answers.unwrap_or(u8::from(has_isat));
    let timer = u8::try_from(spec.timer.unwrap_or(0).min(255)).unwrap_or(255);

    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.push(ver_byte);
    body.push(questions);
    body.push(answers);
    body.push(timer);

    if has_isat {
        let mut flags = 0x84u8; // complete (0x80) | UDP transport (0x04)
        if spec.guid.is_some() {
            flags |= 0x40;
        }
        let count = u8::from(spec.busname.is_some());
        body.push(flags);
        body.push(count);
        body.extend_from_slice(&spec.nsport.unwrap_or(0).to_be_bytes());
        if let Some(guid) = spec.guid.as_deref() {
            let mut gbuf = [0u8; 16];
            let n = guid.len().min(16);
            if let Some(src) = guid.get(..n)
                && let Some(dst) = gbuf.get_mut(..n)
            {
                dst.copy_from_slice(src);
            }
            body.extend_from_slice(&gbuf);
        }
        if let Some(name) = spec.busname {
            let nb = name.as_bytes();
            let nlen = nb.len().min(255);
            body.push(u8::try_from(nlen).unwrap_or(255));
            if let Some(s) = nb.get(..nlen) {
                body.extend_from_slice(s);
            }
        }
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
