//! TeamSpeak 2 Voice Protocol (`ts2`) wire payload builder.
//!
//! Standard: TeamSpeak 2 Proprietary UDP Protocol (UDP 8767).

use alloc::vec::Vec;

use crate::ast::Ts2Spec;
use crate::builders::WireContext;
use crate::builders::carriers::crc32_ieee;

/// Default zero-modifier `ts2` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xf4, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xcf, 0x37, 0x47, 0xd2, 0x00, 0x00, 0x00, 0x00,
];

/// Appends a 1-byte length-prefixed UTF-8 string (clamped to 255 bytes) to `out`.
fn push_pstr(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(255);
    out.push(len as u8);
    out.extend_from_slice(&b[..len]);
}

/// Builds a `ts2` wire payload from `spec` and `payload_bytes`.
pub fn build_ts2_payload(
    _ctx: &WireContext<'_>,
    spec: &Ts2Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Ts2Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.extend_from_slice(&spec.pktclass.unwrap_or(0xf4be).to_be_bytes());
    out.extend_from_slice(&spec.pkttype.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.privkey.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.pubkey.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.pktcnt.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(spec.codec.unwrap_or(0));
    out.extend_from_slice(&[0u8; 3]);

    if spec.clientver.is_some()
        || spec.nickname.is_some()
        || spec.loginname.is_some()
        || spec.password.is_some()
    {
        push_pstr(&mut out, spec.clientver.unwrap_or(""));
        push_pstr(&mut out, spec.nickname.unwrap_or(""));
        push_pstr(&mut out, spec.loginname.unwrap_or(""));
        push_pstr(&mut out, spec.password.unwrap_or(""));
    }
    if let Some(ref extra) = spec.bodyhex {
        out.extend_from_slice(extra);
    }

    let crc = crc32_ieee(&out);
    out[16..20].copy_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
