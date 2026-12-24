//! Amateur Radio AX.25 over IP (`ax25`) wire builder.
//!
//! Standard: AX.25 Link Access Protocol v2.2 / RFC 1226 / IP Proto 93.

use crate::ast::Ax25Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Encodes a 6-character padded AX.25 callsign shifted left by 1 bit plus the SSID byte.
fn push_callsign(out: &mut Vec<u8>, call: &str, ssid: u8, hbit: bool, last: bool) {
    let bytes = call.as_bytes();
    for i in 0..6 {
        let c = bytes.get(i).copied().unwrap_or(b' ');
        out.push(c << 1);
    }
    let mut s = 0x60 | ((ssid & 0x0F) << 1);
    if hbit {
        s |= 0x80;
    }
    if last {
        s |= 0x01;
    }
    out.push(s);
}

/// Builds a `ax25` wire payload from `spec` and `payload_bytes`.
pub fn build_ax25_payload(
    _ctx: &WireContext<'_>,
    spec: &Ax25Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let dstcall = spec.dstcall.unwrap_or("APRS");
    let dstssid = spec.dstssid.unwrap_or(0);
    let srccall = spec.srccall.unwrap_or("N0CALL");
    let srcssid = spec.srcssid.unwrap_or(0);
    let has_digi = spec.digicall.is_some();
    let mut control = spec.control.unwrap_or(0x03);
    if spec.ui == Some(true) {
        control = 0x03;
    }
    if spec.sabm == Some(true) {
        control = 0x2F;
    }
    if spec.ua == Some(true) {
        control = 0x63;
    }
    let pid = spec.pid.unwrap_or(0xF0);
    let info = spec.info.unwrap_or("TEST");
    let mut body = Vec::with_capacity(28 + info.len() + payload_bytes.len());
    push_callsign(&mut body, dstcall, dstssid, false, false);
    push_callsign(&mut body, srccall, srcssid, false, !has_digi);
    if let Some(dc) = spec.digicall {
        push_callsign(
            &mut body,
            dc,
            spec.digissid.unwrap_or(0),
            spec.digihbit.unwrap_or(false),
            true,
        );
    }
    body.push(control);
    body.push(pid);
    body.extend_from_slice(info.as_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
