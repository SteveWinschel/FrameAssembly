//! ICQ Legacy UDP Protocol (`icq`) wire payload builder.
//!
//! Standard: Mirabilis ICQ UDP v2–v5 Protocol (UDP 4000).

use alloc::vec::Vec;

use crate::ast::IcqSpec;
use crate::builders::WireContext;

/// Default zero-modifier `icq` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `icq` wire payload from `spec` and `payload_bytes`.
pub fn build_icq_payload(
    _ctx: &WireContext<'_>,
    spec: &IcqSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == IcqSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(40 + payload_bytes.len());
    out.extend_from_slice(&spec.icqver.unwrap_or(5).to_le_bytes());
    out.extend_from_slice(&spec.icqzero.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.uin.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.icqcmd.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.icqseq1.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.icqseq2.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.checkcode.unwrap_or(0).to_le_bytes());

    if spec.clientport.is_some()
        || spec.status.is_some()
        || spec.password.is_some()
        || spec.msgtext.is_some()
    {
        let pw = spec.password.unwrap_or("").as_bytes();
        let msg = spec.msgtext.unwrap_or("").as_bytes();
        out.extend_from_slice(&spec.clientport.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&spec.status.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&(pw.len() as u16).to_le_bytes());
        out.extend_from_slice(pw);
        out.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        out.extend_from_slice(msg);
    }

    out.extend_from_slice(payload_bytes);
    out
}
