//! Lightweight Access Point Protocol (`lwapp`) wire payload builder.
//!
//! Standard: RFC 5412.

use crate::ast::LwappSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `lwapp` wire payload from `spec` and `payload_bytes`.
pub fn build_lwapp_payload(
    _ctx: &WireContext<'_>,
    spec: &LwappSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let apid = spec.apid.unwrap_or([0; 6]);
    let version = spec.version.unwrap_or(0) & 0x03;
    let rid = spec.rid.unwrap_or(0) & 0x07;
    let cbit = u8::from(!spec.dataplane || spec.control);
    let b6 = (version << 6)
        | (rid << 3)
        | (cbit << 2)
        | (u8::from(spec.fragbit) << 1)
        | u8::from(spec.lastfrag);
    let fragid = spec.fragid.unwrap_or(0);
    let msgtype = spec.msgtype.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(0);
    let elems = spec.elems.as_deref().unwrap_or(&[]);

    let mut body = Vec::with_capacity(18 + elems.len() + payload_bytes.len());
    body.extend_from_slice(&apid);
    body.push(b6);
    body.push(fragid);
    body.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, msgtype, seqnum]);
    body.extend_from_slice(&(elems.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
    if elems.is_empty() && payload_bytes.is_empty() {
        body.extend_from_slice(&[0x00, 0x00]);
    } else {
        body.extend_from_slice(elems);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 10).min(usize::from(u16::MAX)) as u16;
    body[8..10].copy_from_slice(&plen.to_be_bytes());
    body
}
