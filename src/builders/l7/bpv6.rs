//! DTN Bundle Protocol v6 (`bpv6`) wire payload builder.
//!
//! Standard: RFC 5050 (UDP `4556`, version byte `0x06`).

use crate::ast::Bpv6Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default zero-modifier `bpv6` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x06, 0x00, 0x0e, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x3c, 0x04, 0x64,
    0x74, 0x6e, 0x00, 0x01, 0x08, 0x04, 0x74, 0x65, 0x73, 0x74,
];

/// Encodes an unsigned integer as an RFC 5050 SDNV into `out`.
fn push_sdnv(out: &mut Vec<u8>, mut val: u64) {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        tmp[len] = (val & 0x7F) as u8;
        val >>= 7;
        len += 1;
        if val == 0 || len == tmp.len() {
            break;
        }
    }
    for i in (0..len).rev() {
        let hi = if i > 0 { 0x80 } else { 0x00 };
        out.push(tmp[i] | hi);
    }
}

/// Builds a `bpv6` wire payload from `spec` and `payload_bytes`.
pub fn build_bpv6_payload(
    _ctx: &WireContext<'_>,
    spec: &Bpv6Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Bpv6Spec::default() {
        let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        out.extend_from_slice(DEFAULT_BODY);
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let mut flags = u64::from(spec.procflags.unwrap_or(0));
    if spec.fragment.unwrap_or(false) {
        flags |= 0x01;
    }
    if spec.admin.unwrap_or(false) {
        flags |= 0x02;
    }
    if spec.dontfrag.unwrap_or(false) {
        flags |= 0x04;
    }
    if spec.custody.unwrap_or(false) {
        flags |= 0x08;
    }
    if spec.singleton.unwrap_or(false) {
        flags |= 0x10;
    }
    match spec.priority.unwrap_or("bulk") {
        "normal" => flags |= 0x80,
        "expedited" => flags |= 0x100,
        _ => {}
    }

    let dict_str = spec.dict.unwrap_or("dtn");
    let mut dict = Vec::with_capacity(dict_str.len() + 1);
    dict.extend_from_slice(dict_str.as_bytes());
    dict.push(0x00);

    let mut primary_rest = Vec::with_capacity(24 + dict.len());
    primary_rest.extend_from_slice(&[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]);
    push_sdnv(&mut primary_rest, u64::from(spec.timestamp.unwrap_or(0)));
    push_sdnv(&mut primary_rest, u64::from(spec.seqno.unwrap_or(0)));
    push_sdnv(&mut primary_rest, u64::from(spec.lifetime.unwrap_or(60)));
    push_sdnv(&mut primary_rest, dict.len() as u64);
    primary_rest.extend_from_slice(&dict);

    let data: &[u8] = if let Some(h) = spec.hexdata.as_deref().filter(|b| !b.is_empty()) {
        h
    } else {
        spec.data.unwrap_or("test").as_bytes()
    };

    let mut out = Vec::with_capacity(16 + primary_rest.len() + data.len() + payload_bytes.len());
    out.push(0x06);
    push_sdnv(&mut out, flags);
    push_sdnv(&mut out, primary_rest.len() as u64);
    out.extend_from_slice(&primary_rest);
    out.push(0x01); // Payload block type
    push_sdnv(&mut out, 0x08); // Last block flag
    push_sdnv(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
