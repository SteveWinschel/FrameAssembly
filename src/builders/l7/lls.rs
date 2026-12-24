//! ATSC 3.0 Low Level Signalling (`lls`) wire payload builder.
//!
//! Standard: ATSC A/331.

use crate::ast::LlsSpec;
use crate::builders::WireContext;
use crate::builders::carriers::gzip_store_rfc1952;
use alloc::vec::Vec;

/// Default zero-modifier `lls` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x01, 0x1f, 0x8b, 0x08, 0x00, 0x0e, 0x48, 0x29, 0x6b, 0x02, 0xff, 0xb3, 0x09,
    0xf6, 0x09, 0xd1, 0xb7, 0x03, 0x00, 0x41, 0x97, 0xc3, 0xd4, 0x06, 0x00, 0x00, 0x00,
];

/// Builds a `lls` wire payload from `spec` and `payload_bytes`.
pub fn build_lls_payload(
    _ctx: &WireContext<'_>,
    spec: &LlsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut tableid = 1u8;
    if spec.slt {
        tableid = 1;
    }
    if spec.rrt {
        tableid = 2;
    }
    if spec.systime {
        tableid = 3;
    }
    if spec.aeat {
        tableid = 4;
    }
    if spec.onscreen {
        tableid = 5;
    }
    if let Some(t) = spec.tableid {
        tableid = t;
    }
    let groupid = spec.groupid.unwrap_or(1);
    let groupcount = spec.groupcount.unwrap_or(0);
    let tablever = spec.tablever.unwrap_or(1);

    let gz_bytes = match spec.xmlbody {
        Some(xml) if xml != "<SLT/>" => gzip_store_rfc1952(xml.as_bytes()),
        _ => DEFAULT_BODY[4..].to_vec(),
    };
    let mut body = Vec::with_capacity(4 + gz_bytes.len() + payload_bytes.len());
    body.extend_from_slice(&[tableid, groupid, groupcount, tablever]);
    body.extend_from_slice(&gz_bytes);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
