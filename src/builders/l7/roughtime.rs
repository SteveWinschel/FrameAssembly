//! Roughtime Secure Time Synchronization Protocol (`roughtime`) wire payload builder.
//!
//! Standard: IETF `draft-ietf-ntp-roughtime` / Google Roughtime (UDP 2002 / 2003).

use alloc::vec::Vec;

use crate::ast::RoughtimeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `roughtime` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x52, 0x4f, 0x55, 0x47, 0x48, 0x54, 0x49, 0x4d, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x4e, 0x4f, 0x4e, 0x43, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa,
];

/// Builds a `roughtime` wire payload from `spec` and `payload_bytes`.
pub fn build_roughtime_payload(
    _ctx: &WireContext<'_>,
    spec: &RoughtimeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RoughtimeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut entries: Vec<([u8; 4], Vec<u8>)> = Vec::new();
    if let Some(ref cert) = spec.certhex
        && !cert.is_empty()
    {
        entries.push((*b"CERT", cert.clone()));
    }
    if let Some(midp) = spec.midpoint
        && midp != 0
    {
        entries.push((*b"MIDP", midp.to_le_bytes().to_vec()));
    }
    let default_nonce = [0xaau8; 64];
    let nonce = spec.nonce.as_deref().unwrap_or(&default_nonce);
    entries.push((*b"NONC", nonce.to_vec()));
    if let Some(pad) = spec.padlen
        && pad != 0
    {
        let n = (pad as usize).min(1024);
        entries.push(([b'P', b'A', b'D', 0xff], alloc::vec![0u8; n]));
    }
    if let Some(rad) = spec.radius
        && rad != 1
    {
        entries.push((*b"RADI", rad.to_le_bytes().to_vec()));
    }
    if let Some(ref root) = spec.roothex
        && !root.is_empty()
    {
        entries.push((*b"ROOT", root.clone()));
    }
    if let Some(ref sig) = spec.sighex
        && !sig.is_empty()
    {
        entries.push(([b'S', b'I', b'G', 0x00], sig.clone()));
    }
    if let Some(ref srv) = spec.srvhash
        && !srv.is_empty()
    {
        entries.push(([b'S', b'R', b'V', 0x00], srv.clone()));
    }
    if let Some(vl) = spec.verlist
        && !vl.is_empty()
    {
        let mut vb = Vec::new();
        for part in vl.split(',') {
            if let Ok(v) = part.trim().parse::<u32>() {
                vb.extend_from_slice(&v.to_le_bytes());
            }
        }
        if !vb.is_empty() {
            entries.push(([b'V', b'E', b'R', 0x00], vb));
        }
    }
    entries.sort_by_key(|(tag, _)| u32::from_le_bytes(*tag));

    let num_tags = spec.numtags.unwrap_or(entries.len() as u32);
    let mut map = Vec::new();
    map.extend_from_slice(&num_tags.to_le_bytes());
    let mut offset = 0u32;
    for (idx, (_, val)) in entries.iter().enumerate() {
        let padded = (val.len() + 3) & !3;
        if idx > 0 {
            map.extend_from_slice(&offset.to_le_bytes());
        }
        offset = offset.saturating_add(padded as u32);
    }
    for (tag, _) in &entries {
        map.extend_from_slice(tag);
    }
    for (_, val) in &entries {
        map.extend_from_slice(val);
        let pad = (4 - (val.len() % 4)) % 4;
        map.resize(map.len() + pad, 0);
    }

    let mut out = Vec::with_capacity(12 + map.len() + payload_bytes.len());
    if !spec.legacy {
        out.extend_from_slice(b"ROUGHTIM");
        out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(&map);
    out.extend_from_slice(payload_bytes);
    out
}
