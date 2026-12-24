//! IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`) Layer 7 wire payload builder.
//!
//! Standard: IEC 61162-450:2018 (<https://webstore.iec.ch/publication/31861>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Iec61162450Spec;
use crate::builders::WireContext;

/// Builds an `iec61162450` wire payload from `spec` and `payload_bytes`.
pub fn build_iec61162450_payload(
    _ctx: &WireContext<'_>,
    spec: &Iec61162450Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let token = spec.token.unwrap_or("UdPbC");
    let srctag = spec.srctag.unwrap_or("IN0001");
    let sentence = spec
        .sentence
        .unwrap_or("$GPZDA,120000.00,01,01,2026,00,00*68");

    let mut tag = String::new();
    let _ = write!(tag, "s:{srctag},c:1700000000");
    if let Some(dst) = spec.dsttag
        && !dst.is_empty()
    {
        let _ = write!(tag, ",d:{dst}");
    }
    if let Some(ln) = spec.lineno
        && ln != 0
    {
        let _ = write!(tag, ",n:{ln}");
    }
    if let Some(grp) = spec.grpcount
        && !grp.is_empty()
    {
        let _ = write!(tag, ",g:{grp}");
    }

    let mut out =
        Vec::with_capacity(token.len() + tag.len() + sentence.len() + 8 + payload_bytes.len());
    out.extend_from_slice(token.as_bytes());
    out.push(0x00);
    out.push(b'\\');
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(b"*00\\");
    out.extend_from_slice(sentence.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
