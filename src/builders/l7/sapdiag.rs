//! SAP Diag Protocol (SAP GUI) (`sapdiag`) wire payload builder.
//!
//! Standard: SAP Diag / Dispatcher Protocol (SAP NetWeaver).

use alloc::vec::Vec;

use crate::ast::SapdiagSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sapdiag` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `sapdiag` wire payload from `spec` and `payload_bytes`.
pub fn build_sapdiag_payload(
    _ctx: &WireContext<'_>,
    spec: &SapdiagSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SapdiagSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let dpheader = spec.dpheader.unwrap_or(false);
    let stepid = spec.stepid.unwrap_or(0);
    let usercmd = spec.usercmd.as_deref().unwrap_or(&[]);

    let mut inner = Vec::with_capacity(8 + if dpheader { 200 } else { 0 } + 2 + usercmd.len());
    if dpheader {
        inner.resize(200, 0);
    }
    inner.push(spec.mode.unwrap_or(1));
    inner.push(spec.comflag.unwrap_or(0));
    inner.push(spec.modestat.unwrap_or(0));
    inner.push(spec.errno.unwrap_or(0));
    inner.push(spec.msgtype.unwrap_or(0));
    inner.push(spec.msginfo.unwrap_or(0));
    inner.push(spec.msgrc.unwrap_or(0));
    inner.push(spec.compress.unwrap_or(0));
    if stepid != 0 {
        inner.push(0x10);
        inner.push(stepid);
    }
    inner.extend_from_slice(usercmd);

    if let Some(target_len) = spec.nilength
        && (target_len as usize) > inner.len()
        && (target_len as usize) <= 65535
    {
        inner.resize(target_len as usize, 0);
    }

    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
