//! Realm Specific IP (`realmrsip`) wire payload builder.
//!
//! Standard: RFC 3102 / RFC 3103.

use crate::ast::RealmrsipSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `realmrsip` wire payload from `spec` and `payload_bytes`.
pub fn build_realmrsip_payload(
    _ctx: &WireContext<'_>,
    spec: &RealmrsipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let mut msgtype = 1u8;
    if spec.regreq {
        msgtype = 2;
    }
    if spec.regresp {
        msgtype = 3;
    }
    if spec.deregreq {
        msgtype = 4;
    }
    if spec.assignreq {
        msgtype = 5;
    }
    if spec.freereq {
        msgtype = 7;
    }
    if spec.extendreq {
        msgtype = 8;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&[version, msgtype, 0, 0]);
    if let Some(cid) = spec.clientid {
        body.extend_from_slice(&[0x01, 0x00, 0x04]);
        body.extend_from_slice(&cid.to_be_bytes());
    }
    if let Some(ref p) = spec.params {
        body.extend_from_slice(p);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 4).min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&plen.to_be_bytes());
    body
}
