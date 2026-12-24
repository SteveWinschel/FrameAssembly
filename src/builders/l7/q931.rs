//! ITU-T Q.931 ISDN Call Control (`q931`) wire payload builder.
//!
//! Standard: ITU-T Q.931 / IANA SCTP PPID 13.

use crate::ast::Q931Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `q931` wire payload from `spec` and `payload_bytes`.
pub fn build_q931_payload(
    _ctx: &WireContext<'_>,
    spec: &Q931Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pd = spec.pd.unwrap_or(8);
    let callref = spec.callref.unwrap_or(1) & 0x7FFF;
    let crflag = spec.crflag;
    let mut msgtype = 0x4Du8;
    if spec.alerting {
        msgtype = 0x01;
    }
    if spec.callproc {
        msgtype = 0x02;
    }
    if spec.setup {
        msgtype = 0x05;
    }
    if spec.connect {
        msgtype = 0x07;
    }
    if spec.disconnect {
        msgtype = 0x45;
    }
    if spec.release {
        msgtype = 0x4D;
    }
    if spec.relcomp {
        msgtype = 0x5A;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(pd);
    if callref <= 0x7F {
        body.push(1);
        body.push((u8::from(crflag) << 7) | (callref as u8));
    } else {
        body.push(2);
        let word = (u16::from(crflag) << 15) | callref;
        body.extend_from_slice(&word.to_be_bytes());
    }
    body.push(msgtype);
    if let Some(cause) = spec.cause {
        body.extend_from_slice(&[0x08, 0x02, 0x80, 0x80 | (cause & 0x7F)]);
    }
    if let Some(ref ies) = spec.ies {
        body.extend_from_slice(ies);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
