//! Health Level Seven v2.x (HL7 over MLLP) (`hl7`) wire payload builder.
//!
//! Standard: HL7 v2.x over MLLP (IANA TCP 2575).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Hl7Spec;
use crate::builders::WireContext;

/// Default zero-modifier `hl7` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0b, 0x4d, 0x53, 0x48, 0x7c, 0x5e, 0x7e, 0x5c, 0x26, 0x7c, 0x53, 0x45, 0x4e, 0x44, 0x7c, 0x46,
    0x41, 0x43, 0x7c, 0x52, 0x45, 0x43, 0x56, 0x7c, 0x46, 0x41, 0x43, 0x7c, 0x32, 0x30, 0x32, 0x36,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x7c, 0x7c, 0x41, 0x44, 0x54, 0x5e,
    0x41, 0x30, 0x31, 0x7c, 0x31, 0x7c, 0x50, 0x7c, 0x32, 0x2e, 0x35, 0x0d, 0x1c, 0x0d,
];

/// Builds an `hl7` wire payload from `spec` and `payload_bytes`.
pub fn build_hl7_payload(
    _ctx: &WireContext<'_>,
    spec: &Hl7Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Hl7Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let sendingapp = spec.sendingapp.unwrap_or("SEND");
    let sendingfac = spec.sendingfac.unwrap_or("FAC");
    let recvapp = spec.recvapp.unwrap_or("RECV");
    let recvfac = spec.recvfac.unwrap_or("FAC");
    let msgtime = spec.msgtime.unwrap_or("20260101000000");
    let msgtype = spec.msgtype.unwrap_or("ADT^A01");
    let controlid = spec.controlid.unwrap_or("1");
    let procid = spec.procid.unwrap_or("P");
    let hl7ver = spec.hl7ver.unwrap_or("2.5");
    let mllp = spec.mllp.unwrap_or(true);
    let ackcode = spec.ackcode.unwrap_or("");
    let segments = spec.segments.unwrap_or("");

    let mut msg = alloc::string::String::with_capacity(96 + segments.len());
    let _ = write!(
        msg,
        "MSH|^~\\&|{sendingapp}|{sendingfac}|{recvapp}|{recvfac}|{msgtime}||{msgtype}|{controlid}|{procid}|{hl7ver}\r"
    );
    if !ackcode.is_empty() {
        let _ = write!(msg, "MSA|{ackcode}|{controlid}\r");
    }
    if !segments.is_empty() {
        msg.push_str(segments);
        if !segments.ends_with('\r') {
            msg.push('\r');
        }
    }

    let mut out = Vec::with_capacity(msg.len() + 3 + payload_bytes.len());
    if mllp {
        out.push(0x0B);
    }
    out.extend_from_slice(msg.as_bytes());
    if mllp {
        out.push(0x1C);
        out.push(0x0D);
    }
    out.extend_from_slice(payload_bytes);
    out
}
