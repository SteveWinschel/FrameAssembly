//! Nasdaq MoldUDP64 (`moldudp64`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq MoldUDP64 Dissemination Specification v1.00.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Moldudp64Spec;
use crate::builders::WireContext;

/// Default zero-modifier `moldudp64` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x53, 0x45, 0x53, 0x53, 0x49, 0x4F, 0x4E, 0x30, 0x30, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00,
];

/// Builds a `moldudp64` wire payload from `spec` and `payload_bytes`.
pub fn build_moldudp64_payload(
    _ctx: &WireContext<'_>,
    spec: &Moldudp64Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Moldudp64Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_sess = spec.session.unwrap_or("SESSION001");
    let sess = crate::parser::unescape_string(raw_sess).unwrap_or_else(|_| String::from(raw_sess));
    let mut sess_buf = [b' '; 10];
    let sb = sess.as_bytes();
    let sn = sb.len().min(10);
    sess_buf[..sn].copy_from_slice(&sb[..sn]);

    let msgdata = spec.msgdata.as_deref().unwrap_or(&[]);
    let default_count = u16::from(!msgdata.is_empty());
    let count = spec.count.unwrap_or(default_count);
    let extra = if msgdata.is_empty() {
        0
    } else {
        2 + msgdata.len()
    };
    let mut out = Vec::with_capacity(20 + extra + payload_bytes.len());
    out.extend_from_slice(&sess_buf);
    out.extend_from_slice(&spec.seqnum.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    if !msgdata.is_empty() {
        out.extend_from_slice(&(u16::try_from(msgdata.len()).unwrap_or(u16::MAX)).to_be_bytes());
        out.extend_from_slice(msgdata);
    }
    out.extend_from_slice(payload_bytes);
    out
}
