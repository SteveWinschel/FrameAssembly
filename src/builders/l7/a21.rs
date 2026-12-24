//! 3GPP2 A21 Interface (`a21`) wire payload builder.
//!
//! Standard: 3GPP2 A.S0008.

use crate::ast::A21Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `a21` wire payload from `spec` and `payload_bytes`.
pub fn build_a21_payload(_ctx: &WireContext<'_>, spec: &A21Spec, payload_bytes: &[u8]) -> Vec<u8> {
    let mut msgtype = 0x02u8;
    if spec.airlink {
        msgtype = 0x01;
    }
    if spec.a21ack {
        msgtype = 0x02;
    }
    if spec.eventnotif {
        msgtype = 0x03;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let corrid = spec.corrid.unwrap_or(1);

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[msgtype, 0x00, 0x04]);
    body.extend_from_slice(&corrid.to_be_bytes());
    if let Some(ref mnid) = spec.mnid {
        let len = mnid.len().min(255);
        body.extend_from_slice(&[0x01, len as u8]);
        body.extend_from_slice(&mnid[..len]);
    }
    if let Some(c) = spec.cause {
        body.extend_from_slice(&[0x02, 0x01, c]);
    }
    if let Some(ev) = spec.eventid {
        body.extend_from_slice(&[0x03, 0x01, ev]);
    }
    if let Some(ref sec) = spec.sectorid {
        let len = sec.len().min(255);
        body.extend_from_slice(&[0x04, len as u8]);
        body.extend_from_slice(&sec[..len]);
    }
    if let Some(pn) = spec.pilotpn {
        body.extend_from_slice(&[0x05, 0x02]);
        body.extend_from_slice(&pn.to_be_bytes());
    }
    if let Some(so) = spec.serviceopt {
        body.extend_from_slice(&[0x06, 0x02]);
        body.extend_from_slice(&so.to_be_bytes());
    }
    if let Some(ref ies) = spec.ies {
        body.extend_from_slice(ies);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
