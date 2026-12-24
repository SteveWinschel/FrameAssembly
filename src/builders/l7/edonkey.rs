//! eDonkey2000 / eMule Peer-to-Peer Protocol (`edonkey`) wire payload builder.
//!
//! Standard: eDonkey2000 / eMule Protocol (TCP 4661..4663 / UDP 4665, 4672).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::EdonkeySpec;
use crate::builders::WireContext;

/// Default zero-modifier `edonkey` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xe3, 0x01, 0x00, 0x00, 0x00, 0x01];

/// Appends a 2-byte LE length-prefixed UTF-8 string to `out`.
fn push_ed_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

/// Builds an `edonkey` wire payload from `spec` and `payload_bytes`.
pub fn build_edonkey_payload(
    _ctx: &WireContext<'_>,
    spec: &EdonkeySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == EdonkeySpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let proto = spec.edproto.unwrap_or(0xe3);
    let msgtype = spec.msgtype.unwrap_or(1);

    let mut mask = 0u16;
    let mut fields = Vec::new();
    if let Some(ref uh) = spec.userhash
        && !uh.is_empty()
    {
        mask |= 0x0001;
        let mut buf = [0u8; 16];
        let n = uh.len().min(16);
        buf[..n].copy_from_slice(&uh[..n]);
        fields.extend_from_slice(&buf);
    }
    if let Some(cid) = spec.clientid
        && cid != 0
    {
        mask |= 0x0002;
        fields.extend_from_slice(&cid.to_le_bytes());
    }
    if let Some(cp) = spec.clientport
        && cp != 4662
    {
        mask |= 0x0004;
        fields.extend_from_slice(&cp.to_le_bytes());
    }
    if let Some(ref fh) = spec.filehash
        && !fh.is_empty()
    {
        mask |= 0x0008;
        let mut buf = [0u8; 16];
        let n = fh.len().min(16);
        buf[..n].copy_from_slice(&fh[..n]);
        fields.extend_from_slice(&buf);
    }
    if let Some(nick) = spec.nick
        && !nick.is_empty()
    {
        mask |= 0x0010;
        push_ed_str(&mut fields, nick);
    }
    if let Some(q) = spec.query
        && !q.is_empty()
    {
        mask |= 0x0020;
        push_ed_str(&mut fields, q);
    }
    if let Some(fnm) = spec.filename
        && !fnm.is_empty()
    {
        mask |= 0x0040;
        push_ed_str(&mut fields, fnm);
    }
    if let Some(IpAddr::V4(v4)) = spec.serverip
        && v4.octets() != [0, 0, 0, 0]
    {
        mask |= 0x0080;
        fields.extend_from_slice(&v4.octets());
    }
    if let Some(sp) = spec.serverport
        && sp != 4661
    {
        mask |= 0x0100;
        fields.extend_from_slice(&sp.to_le_bytes());
    }

    let body_len = 1 + if mask != 0 { 2 + fields.len() } else { 0 };
    let mut out = Vec::with_capacity(5 + body_len + payload_bytes.len());
    out.push(proto);
    out.extend_from_slice(&(body_len as u32).to_le_bytes());
    out.push(msgtype);
    if mask != 0 {
        out.extend_from_slice(&mask.to_le_bytes());
        out.extend_from_slice(&fields);
    }
    out.extend_from_slice(payload_bytes);
    out
}
