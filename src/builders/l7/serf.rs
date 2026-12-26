//! HashiCorp Serf / Consul SWIM Gossip (`serf`) Layer 7 wire payload builder.
//!
//! Standard: HashiCorp Serf / Memberlist Wire Spec (<https://github.com/hashicorp/memberlist/blob/master/net.go>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SerfSpec;
use crate::builders::WireContext;

/// Default zero-modifier `serf` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x83, 0xA3, 0x73, 0x65, 0x71, 0x01, 0xA4, 0x6E, 0x6F, 0x64, 0x65, 0xA5, 0x6E, 0x6F, 0x64,
    0x65, 0x31,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Appends a MessagePack UTF-8 string value.
fn mp_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    if b.len() <= 31 {
        out.push(0xA0 | (b.len() as u8));
    } else {
        out.push(0xD9);
        out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
    }
    out.extend_from_slice(&b[..b.len().min(255)]);
}

/// Appends a MessagePack unsigned integer value.
fn mp_u32(out: &mut Vec<u8>, v: u32) {
    if v <= 0x7F {
        out.push(v as u8);
    } else if v <= 0xFF {
        out.push(0xCC);
        out.push(v as u8);
    } else if v <= 0xFFFF {
        out.push(0xCD);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else {
        out.push(0xCE);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Builds a `serf` wire payload from `spec` and `payload_bytes`.
pub fn build_serf_payload(
    _ctx: &WireContext<'_>,
    spec: &SerfSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SerfSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let msgtype = spec.msgtype.unwrap_or(0);
    if let Some(raw) = spec.raw.as_deref() {
        let mut out = Vec::with_capacity(1 + raw.len() + payload_bytes.len());
        out.push(msgtype);
        out.extend_from_slice(raw);
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let node = spec.node.map(dec).unwrap_or_else(|| String::from("node1"));
    let has_inc = spec.incarnation.is_some();
    let has_port = spec.portnum.is_some();
    let map_len: u8 = 2 + u8::from(has_inc) + u8::from(has_port);

    let mut out = Vec::with_capacity(32 + node.len() + payload_bytes.len());
    out.push(msgtype);
    out.push(0x80 | map_len);
    mp_str(&mut out, "seq");
    mp_u32(&mut out, spec.seqno.unwrap_or(1));
    mp_str(&mut out, "node");
    mp_str(&mut out, &node);
    if let Some(inc) = spec.incarnation {
        mp_str(&mut out, "incarnation");
        mp_u32(&mut out, inc);
    }
    if let Some(port) = spec.portnum {
        mp_str(&mut out, "port");
        mp_u32(&mut out, u32::from(port));
    }
    out.extend_from_slice(payload_bytes);
    out
}
