//! OMA Internal Location Protocol (`ilp`) wire payload builder.
//!
//! Standard: OMA ILP v2.0.

use crate::ast::IlpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ilp` wire payload from `spec` and `payload_bytes`.
pub fn build_ilp_payload(_ctx: &WireContext<'_>, spec: &IlpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let major = spec.major.unwrap_or(0);
    let minor = spec.minor.unwrap_or(0);
    let servind = spec.servind.unwrap_or(0);
    let mut choice = 0u8;
    if spec.preq {
        choice = 0;
    }
    if spec.pres {
        choice = 1;
    }
    if spec.pinit {
        choice = 2;
    }
    if spec.ppos {
        choice = 3;
    }
    if spec.pend {
        choice = 4;
    }
    let sessionid = spec.sessionid.unwrap_or(0);

    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, major, minor, servind, choice]);
    body.extend_from_slice(&sessionid.to_be_bytes());
    if let Some(ref pdu) = spec.pdubytes {
        body.extend_from_slice(pdu);
    } else {
        body.resize(20, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[0..2].copy_from_slice(&total.to_be_bytes());
    body
}
