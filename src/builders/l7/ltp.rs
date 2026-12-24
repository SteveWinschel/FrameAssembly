//! Licklider Transmission Protocol (LTP) (`ltp`) wire payload builder.
//!
//! Standard: RFC 5326 (UDP `1113`).

use crate::ast::LtpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an LTP segment type keyword or numeric nibble.
fn parse_segtype(val: &str) -> u8 {
    match val {
        "reddata" => 0,
        "redcp" => 1,
        "redeorp" => 2,
        "redeob" => 3,
        "greendata" => 4,
        "greeneob" => 7,
        "reports" => 8,
        "reportack" => 9,
        "cs" => 12,
        "csack" => 13,
        other => other.parse::<u8>().unwrap_or(0) & 0x0F,
    }
}

/// Encodes an unsigned integer as an RFC 5326 SDNV into `out`.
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
        out.push(tmp[i] | if i > 0 { 0x80 } else { 0 });
    }
}

/// Builds an `ltp` wire payload from `spec` and `payload_bytes`.
pub fn build_ltp_payload(
    _ctx: &WireContext<'_>,
    spec: &LtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let segtype = spec.segtype.map_or(0, parse_segtype) & 0x0F;
    let hdrexts = spec.hdrexts.unwrap_or(0) & 0x0F;
    let trlexts = spec.trlexts.unwrap_or(0) & 0x0F;
    let data: &[u8] = if let Some(h) = spec.hexdata.as_deref().filter(|b| !b.is_empty()) {
        h
    } else {
        spec.data.unwrap_or("test").as_bytes()
    };

    let mut out = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    out.push((version << 4) | segtype);
    push_sdnv(&mut out, u64::from(spec.originator.unwrap_or(1)));
    push_sdnv(&mut out, u64::from(spec.sessionno.unwrap_or(1)));
    out.push((hdrexts << 4) | trlexts);
    push_sdnv(&mut out, u64::from(spec.clientid.unwrap_or(1)));
    push_sdnv(&mut out, u64::from(spec.offset.unwrap_or(0)));
    push_sdnv(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
