//! WAP Wireless Session Protocol (`wsp`) wire payload builder.
//!
//! Standard: WAP-230-WSP.

use crate::ast::WspSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `wsp` wire payload from `spec` and `payload_bytes`.
pub fn build_wsp_payload(
    _ctx: &WireContext<'_>,
    spec: &WspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let tid = spec.tid.unwrap_or(1);
    let mut pdutype = 0x40u8;
    if spec.connect {
        pdutype = 0x01;
    }
    if spec.connectreply {
        pdutype = 0x02;
    }
    if spec.reply {
        pdutype = 0x04;
    }
    if spec.disconnect {
        pdutype = 0x05;
    }
    if spec.push {
        pdutype = 0x06;
    }
    if spec.get {
        pdutype = 0x40;
    }
    if spec.post {
        pdutype = 0x60;
    }
    if let Some(p) = spec.pdutype {
        pdutype = p;
    }

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[tid, pdutype]);
    match pdutype {
        0x40 | 0x60 => {
            let uri = spec.uri.unwrap_or("/");
            let len = uri.len().min(255);
            body.push(len as u8);
            body.extend_from_slice(&uri.as_bytes()[..len]);
            if pdutype == 0x60 {
                body.push(spec.contenttype.unwrap_or(0));
            }
        }
        0x04 => {
            body.push(spec.status.unwrap_or(0x20));
            if let Some(ct) = spec.contenttype {
                body.extend_from_slice(&[0x01, ct]);
            } else {
                body.push(0x00);
            }
        }
        _ => {}
    }
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
