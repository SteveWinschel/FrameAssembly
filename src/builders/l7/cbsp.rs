//! Cell Broadcast Service Protocol (`cbsp`) wire payload builder.
//!
//! Standard: 3GPP TS 48.049.

use crate::ast::CbspSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `cbsp` wire payload from `spec` and `payload_bytes`.
pub fn build_cbsp_payload(
    _ctx: &WireContext<'_>,
    spec: &CbspSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = 0x11u8;
    if spec.writereplace {
        msgtype = 0x01;
    }
    if spec.kill {
        msgtype = 0x04;
    }
    if spec.loadquery {
        msgtype = 0x07;
    }
    if spec.msgstatus {
        msgtype = 0x0A;
    }
    if spec.restart {
        msgtype = 0x0E;
    }
    if spec.failure {
        msgtype = 0x0F;
    }
    if spec.reset {
        msgtype = 0x10;
    }
    if spec.resetcomplete {
        msgtype = 0x11;
    }
    if spec.keepalive {
        msgtype = 0x13;
    }
    if spec.keepalivecomp {
        msgtype = 0x14;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&[msgtype, 0, 0, 0]);
    if let Some(id) = spec.msgid {
        body.push(0x01);
        body.extend_from_slice(&id.to_be_bytes());
    }
    if let Some(sn) = spec.serialnum {
        body.push(0x02);
        body.extend_from_slice(&sn.to_be_bytes());
    }
    if let Some(rp) = spec.repperiod {
        body.extend_from_slice(&[0x0B, rp]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 4).min(0x00FF_FFFF);
    body[1] = ((plen >> 16) & 0xFF) as u8;
    body[2] = ((plen >> 8) & 0xFF) as u8;
    body[3] = (plen & 0xFF) as u8;
    body
}
