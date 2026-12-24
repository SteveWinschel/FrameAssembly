//! ATM over TCP (ATMTCP) (`atmtcp`) wire builder.
//!
//! Standard: Linux atm-tools ATMTCP (IANA TCP 2812).

use crate::ast::AtmtcpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `atmtcp` wire payload from `spec` and `payload_bytes`.
pub fn build_atmtcp_payload(
    _ctx: &WireContext<'_>,
    spec: &AtmtcpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let vpi = spec.vpi.unwrap_or(0) & 0x0FFF;
    let vci = spec.vci.unwrap_or(32);
    let is_ctrl = spec.control.unwrap_or(false)
        || spec.cmdtype.is_some()
        || spec.result.is_some()
        || spec.qosclass.is_some()
        || spec.pcr.is_some();
    let data = spec.body.as_deref().unwrap_or(&[]);
    let padlen = usize::from(spec.padlen.unwrap_or(0));
    let mut body = Vec::with_capacity(24 + data.len() + padlen + payload_bytes.len());
    body.extend_from_slice(&vpi.to_be_bytes());
    body.extend_from_slice(&vci.to_be_bytes());
    if is_ctrl {
        body.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        body.extend_from_slice(&spec.cmdtype.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.result.unwrap_or(0).to_be_bytes());
        body.push(spec.qosclass.unwrap_or(0));
        body.extend_from_slice(&spec.pcr.unwrap_or(0).to_be_bytes());
    } else {
        let length = spec.length.unwrap_or((data.len() + padlen) as u32);
        body.extend_from_slice(&length.to_be_bytes());
        body.extend_from_slice(data);
        if padlen > 0 {
            body.resize(body.len() + padlen, 0);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
