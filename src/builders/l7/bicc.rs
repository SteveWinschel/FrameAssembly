//! Bearer Independent Call Control (`bicc`) wire payload builder.
//!
//! Standard: ITU-T Q.1901.

use crate::ast::BiccSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `bicc` wire payload from `spec` and `payload_bytes`.
pub fn build_bicc_payload(
    _ctx: &WireContext<'_>,
    spec: &BiccSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cic = spec.cic.unwrap_or(1);
    let mut msgtype = 0x10u8;
    if spec.iam {
        msgtype = 0x01;
    }
    if spec.acm {
        msgtype = 0x06;
    }
    if spec.anm {
        msgtype = 0x09;
    }
    if spec.rel {
        msgtype = 0x0C;
    }
    if spec.rlc {
        msgtype = 0x10;
    }
    if spec.cpg {
        msgtype = 0x2C;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let optptr = spec.optptr.unwrap_or(0);

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&cic.to_le_bytes());
    body.push(msgtype);
    if msgtype == 0x0C {
        let cause = spec.cause.unwrap_or(16) & 0x7F;
        body.push(0x02);
        body.push(optptr);
        body.push(0x02);
        body.push(0x80);
        body.push(0x80 | cause);
    } else {
        body.push(optptr);
    }
    if let Some(ref p) = spec.params {
        body.extend_from_slice(p);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
