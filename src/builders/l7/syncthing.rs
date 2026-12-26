//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) Layer 7 wire payload builder.
//!
//! Standard: Syncthing BEP v1 Spec (<https://docs.syncthing.net/specs/bep-v1.html>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SyncthingSpec;
use crate::builders::WireContext;

/// Default zero-modifier `syncthing` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x2E, 0xA7, 0xD9, 0x0B, 0x00, 0x07, 0x0A, 0x05, 0x6E, 0x6F, 0x64, 0x65, 0x31,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Encodes a protobuf length-delimited string field with varint length.
fn push_pb_str(out: &mut Vec<u8>, field_tag: u8, s: &str) {
    out.push(field_tag);
    let mut len = s.len();
    loop {
        let mut b = (len & 0x7F) as u8;
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(s.as_bytes());
}

/// Builds a `syncthing` wire payload from `spec` and `payload_bytes`.
pub fn build_syncthing_payload(
    _ctx: &WireContext<'_>,
    spec: &SyncthingSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SyncthingSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let magic = spec.magic.unwrap_or(0x2EA7_D90B);
    let pb = if let Some(raw) = spec.body.as_deref() {
        raw.to_vec()
    } else {
        let mut v = Vec::with_capacity(32);
        let dev = spec
            .devicename
            .map(dec)
            .unwrap_or_else(|| String::from("node1"));
        push_pb_str(&mut v, 0x0A, &dev);
        if let Some(cn) = spec.clientname.map(dec).filter(|s| !s.is_empty()) {
            push_pb_str(&mut v, 0x12, &cn);
        }
        if let Some(cv) = spec.clientver.map(dec).filter(|s| !s.is_empty()) {
            push_pb_str(&mut v, 0x1A, &cv);
        }
        v
    };

    let pb_len = u16::try_from(pb.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(6 + pb.len() + payload_bytes.len());
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&pb_len.to_be_bytes());
    out.extend_from_slice(&pb);
    out.extend_from_slice(payload_bytes);
    out
}
