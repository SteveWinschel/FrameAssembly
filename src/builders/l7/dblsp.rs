//! Dropbox LAN Sync Protocol (`dblsp`) wire payload builder.
//!
//! Standard: Dropbox LAN Sync Protocol v1 (TCP 17500).

use alloc::vec::Vec;

use crate::ast::DblspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dblsp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x16, 0x03, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dblsp` wire payload from `spec` and `payload_bytes`.
pub fn build_dblsp_payload(
    _ctx: &WireContext<'_>,
    spec: &DblspSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == DblspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let msgtype = if let Some(t) = spec.msgtype {
        t
    } else if spec.appdata.unwrap_or(false) {
        23
    } else if spec.alert.unwrap_or(false) {
        21
    } else if spec.ccs.unwrap_or(false) {
        20
    } else {
        22
    };
    let magic = spec.magic.unwrap_or(0x0300);
    let major = spec.major.unwrap_or((magic >> 8) as u8);
    let minor = spec.minor.unwrap_or((magic & 0xFF) as u8);

    let default_body = [0u8; 16];
    let mut body = spec.bodyhex.as_deref().unwrap_or(&default_body).to_vec();
    if let Some(target_len) = spec.reclen
        && (target_len as usize) > body.len()
    {
        body.resize(target_len as usize, 0);
    }

    let mut out = Vec::with_capacity(6 + body.len() + payload_bytes.len());
    out.push(msgtype);
    out.push(major);
    out.push(minor);
    out.push(0x00);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
