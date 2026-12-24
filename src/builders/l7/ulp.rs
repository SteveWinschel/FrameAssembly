//! OMA SUPL UserPlane Location (`ulp`) wire payload builder.
//!
//! Standard: OMA SUPL v2.0 (ULP).

use crate::ast::UlpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ulp` wire payload from `spec` and `payload_bytes`.
pub fn build_ulp_payload(
    _ctx: &WireContext<'_>,
    spec: &UlpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let major = spec.major.unwrap_or(2);
    let minor = spec.minor.unwrap_or(0);
    let servind = spec.servind.unwrap_or(0);
    let sessionid = spec.sessionid.unwrap_or(0);
    let mut choice = 0u8;
    if spec.suplinit {
        choice = 0;
    }
    if spec.suplstart {
        choice = 1;
    }
    if spec.suplresp {
        choice = 2;
    }
    if spec.suplposinit {
        choice = 3;
    }
    if spec.suplpos {
        choice = 4;
    }
    if spec.suplend {
        choice = 5;
    }

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, major, minor, servind]);
    body.extend_from_slice(&sessionid.to_be_bytes());
    body.push(choice);
    body.resize(12, 0);
    if let Some(m) = spec.msisdn {
        let len = m.len().min(255);
        body.extend_from_slice(&[0x01, len as u8]);
        body.extend_from_slice(&m.as_bytes()[..len]);
    }
    if let Some(im) = spec.imsi {
        let len = im.len().min(255);
        body.extend_from_slice(&[0x02, len as u8]);
        body.extend_from_slice(&im.as_bytes()[..len]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[0..2].copy_from_slice(&total.to_be_bytes());
    body
}
