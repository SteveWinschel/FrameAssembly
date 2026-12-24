//! IBM/Lotus Sametime Community Protocol (`sametime`) wire payload builder.
//!
//! Standard: IBM/Lotus Sametime Community TCP Protocol (TCP 1533).

use alloc::vec::Vec;

use crate::ast::SametimeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sametime` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `sametime` wire payload from `spec` and `payload_bytes`.
pub fn build_sametime_payload(
    _ctx: &WireContext<'_>,
    spec: &SametimeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SametimeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let has_ext = spec.majorver.is_some()
        || spec.minorver.is_some()
        || spec.srvapp.is_some()
        || spec.serviceid.is_some()
        || spec.logintype.is_some()
        || spec.userid.is_some()
        || spec.password.is_some()
        || spec.bodyhex.is_some();

    let mut ext = Vec::new();
    if has_ext {
        let uid = spec.userid.unwrap_or("").as_bytes();
        let pw = spec.password.unwrap_or("").as_bytes();
        let body = spec.bodyhex.as_deref().unwrap_or(&[]);
        ext.extend_from_slice(&spec.majorver.unwrap_or(30).to_be_bytes());
        ext.extend_from_slice(&spec.minorver.unwrap_or(29).to_be_bytes());
        ext.extend_from_slice(&spec.srvapp.unwrap_or(0).to_be_bytes());
        ext.extend_from_slice(&spec.serviceid.unwrap_or(0).to_be_bytes());
        ext.extend_from_slice(&spec.logintype.unwrap_or(0).to_be_bytes());
        ext.extend_from_slice(&(uid.len() as u16).to_be_bytes());
        ext.extend_from_slice(uid);
        ext.extend_from_slice(&(pw.len() as u16).to_be_bytes());
        ext.extend_from_slice(pw);
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(body);
    }

    let stlen = spec.stlen.unwrap_or((16 + ext.len()) as u32);
    let mut out = Vec::with_capacity(20 + ext.len() + payload_bytes.len());
    out.extend_from_slice(&stlen.to_be_bytes());
    out.extend_from_slice(&spec.sttype.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.stoptions.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.channelid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&ext);
    out.extend_from_slice(payload_bytes);
    out
}
