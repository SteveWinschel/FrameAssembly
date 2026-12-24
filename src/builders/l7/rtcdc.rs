//! WebRTC Data Channel Establishment (`rtcdc`) wire payload builder.
//!
//! Standard: RFC 8832.

use crate::ast::RtcdcSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `rtcdc` wire payload from `spec` and `payload_bytes`.
pub fn build_rtcdc_payload(
    _ctx: &WireContext<'_>,
    spec: &RtcdcSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = 3u8;
    if spec.openack {
        msgtype = 2;
    }
    if spec.openreq {
        msgtype = 3;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    if msgtype == 2 {
        let mut body = Vec::with_capacity(1 + payload_bytes.len());
        body.push(0x02);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return body;
    }
    let mut chantype = spec.chantype.unwrap_or(0);
    if spec.unordered {
        chantype |= 0x80;
    } else if spec.ordered {
        chantype &= !0x80;
    }
    let priority = spec.priority.unwrap_or(0);
    let reliability = spec.reliability.unwrap_or(0);
    let label = spec.label.unwrap_or("test");
    let subproto = spec.subproto.unwrap_or("");
    let llen = label.len().min(usize::from(u16::MAX)) as u16;
    let slen = subproto.len().min(usize::from(u16::MAX)) as u16;

    let mut body =
        Vec::with_capacity(12 + usize::from(llen) + usize::from(slen) + payload_bytes.len());
    body.extend_from_slice(&[msgtype, chantype]);
    body.extend_from_slice(&priority.to_be_bytes());
    body.extend_from_slice(&reliability.to_be_bytes());
    body.extend_from_slice(&llen.to_be_bytes());
    body.extend_from_slice(&slen.to_be_bytes());
    body.extend_from_slice(&label.as_bytes()[..usize::from(llen)]);
    body.extend_from_slice(&subproto.as_bytes()[..usize::from(slen)]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
