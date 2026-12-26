//! BSD Talk v1 Control Protocol (`talk`) Layer 7 wire payload builder.
//!
//! Standard: BSD 4.2 talkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::TalkSpec;
use crate::builders::WireContext;

/// Default zero-modifier `talk` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x30, 0x39, 0x0A, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x30, 0x39, 0x0A, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8, 0x61, 0x6C, 0x69, 0x63,
    0x65, 0x00, 0x00, 0x00, 0x00, 0x62, 0x6F, 0x62, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x70, 0x74, 0x73, 0x2F, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Copies a UTF-8 string into a fixed NUL-padded slot.
fn write_slot(dst: &mut [u8], text: &str) {
    let b = text.as_bytes();
    let n = b.len().min(dst.len());
    dst[..n].copy_from_slice(&b[..n]);
}

/// Builds a `talk` wire payload from `spec` and `payload_bytes`.
pub fn build_talk_payload(
    _ctx: &WireContext<'_>,
    spec: &TalkSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TalkSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut pkt = [0u8; 80];
    pkt[0] = 0x01; // talk v1
    pkt[1] = spec.msgtype.unwrap_or(0);
    pkt[2] = spec.answer.unwrap_or(0);
    pkt[4..8].copy_from_slice(&spec.idnum.unwrap_or(0).to_be_bytes());
    let ans = spec.ansaddr.unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    pkt[8..12].copy_from_slice(&[0x02, 0x00, 0x30, 0x39]);
    pkt[12..16].copy_from_slice(&ans.octets());
    let ctl = spec.ctladdr.unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    pkt[24..28].copy_from_slice(&[0x02, 0x00, 0x30, 0x39]);
    pkt[28..32].copy_from_slice(&ctl.octets());
    pkt[40..44].copy_from_slice(&spec.pid.unwrap_or(1000).to_be_bytes());
    let luser = spec.luser.map(dec).unwrap_or_else(|| String::from("alice"));
    let ruser = spec.ruser.map(dec).unwrap_or_else(|| String::from("bob"));
    let rtty = spec.rtty.map(dec).unwrap_or_else(|| String::from("pts/0"));
    write_slot(&mut pkt[44..53], &luser);
    write_slot(&mut pkt[53..64], &ruser);
    write_slot(&mut pkt[64..80], &rtty);

    let mut out = Vec::with_capacity(80 + payload_bytes.len());
    out.extend_from_slice(&pkt);
    out.extend_from_slice(payload_bytes);
    out
}
