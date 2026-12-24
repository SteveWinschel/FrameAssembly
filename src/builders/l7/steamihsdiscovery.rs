//! Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`) wire payload builder.
//!
//! Standard: Valve Steam IHS Discovery UDP Protobuf Protocol (UDP 27036).

use alloc::vec::Vec;

use crate::ast::SteamihsdiscoverySpec;
use crate::builders::WireContext;

/// Default 8-byte Steam IHS discovery magic signature.
const DEF_SIG: [u8; 8] = [0xff, 0xff, 0xff, 0xff, 0x21, 0x4c, 0x5f, 0xa0];

/// Default zero-modifier `steamihsdiscovery` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x21, 0x4c, 0x5f, 0xa0, 0x04, 0x00, 0x00, 0x00, 0x08, 0x01, 0x10, 0x01,
    0x00, 0x00, 0x00, 0x00,
];

/// Encodes a protobuf unsigned base-128 varint into `out`.
fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Builds a `steamihsdiscovery` wire payload from `spec` and `payload_bytes`.
pub fn build_steamihsdiscovery_payload(
    _ctx: &WireContext<'_>,
    spec: &SteamihsdiscoverySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SteamihsdiscoverySpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut sig = DEF_SIG;
    if let Some(ref s) = spec.signature {
        let n = s.len().min(8);
        sig[..n].copy_from_slice(&s[..n]);
    }

    let mut hdr = Vec::new();
    hdr.push(0x08);
    push_varint(&mut hdr, u64::from(spec.msgtype.unwrap_or(1)));
    hdr.push(0x10);
    push_varint(&mut hdr, spec.clientid.unwrap_or(1));
    if let Some(inst) = spec.instanceid
        && inst != 0
    {
        hdr.push(0x18);
        push_varint(&mut hdr, u64::from(inst));
    }
    if let Some(seq) = spec.seqnum
        && seq != 0
    {
        hdr.push(0x20);
        push_varint(&mut hdr, u64::from(seq));
    }

    let body = if let Some(ref raw) = spec.bodyhex
        && !raw.is_empty()
    {
        raw.clone()
    } else {
        let mut b = Vec::new();
        if let Some(h) = spec.hostname
            && !h.is_empty()
        {
            b.push(0x0a);
            push_varint(&mut b, h.len() as u64);
            b.extend_from_slice(h.as_bytes());
        }
        if let Some(o) = spec.osname
            && !o.is_empty()
        {
            b.push(0x12);
            push_varint(&mut b, o.len() as u64);
            b.extend_from_slice(o.as_bytes());
        }
        if let Some(cp) = spec.connectport
            && cp != 27_031
        {
            b.push(0x18);
            push_varint(&mut b, u64::from(cp));
        }
        if let Some(sid) = spec.steamid
            && sid != 0
        {
            b.push(0x20);
            push_varint(&mut b, sid);
        }
        b
    };

    let mut out = Vec::with_capacity(16 + hdr.len() + body.len() + payload_bytes.len());
    out.extend_from_slice(&sig);
    out.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
