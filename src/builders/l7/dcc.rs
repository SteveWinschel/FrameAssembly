//! Distributed Checksum Clearinghouse (DCC) (`dcc`) wire payload builder.
//!
//! Standard: Rhyolite Software DCC Client-Server UDP Protocol (UDP 6277).

use alloc::vec::Vec;

use crate::ast::DccSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dcc` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x2c, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dcc` wire payload from `spec` and `payload_bytes`.
pub fn build_dcc_payload(
    _ctx: &WireContext<'_>,
    spec: &DccSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == DccSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut mask = 0u8;
    let mut base = [0u8; 44];
    base[2..4].copy_from_slice(&spec.dccver.unwrap_or(1).to_be_bytes());
    base[4] = spec.dccop.unwrap_or(1);
    base[5] = spec.dcctag.unwrap_or(0);
    base[6] = spec.dccflags.unwrap_or(0);
    base[8..12].copy_from_slice(&spec.clientid.unwrap_or(0).to_be_bytes());
    base[12..16].copy_from_slice(&spec.dccseq.unwrap_or(0).to_be_bytes());

    if let Some(tc) = spec.targetcnt
        && tc != 1
    {
        mask |= 0x01;
        base[16..20].copy_from_slice(&tc.to_be_bytes());
    }
    if let Some(ref bck) = spec.bodyck
        && !bck.is_empty()
    {
        mask |= 0x02;
        let n = bck.len().min(16);
        base[20..20 + n].copy_from_slice(&bck[..n]);
    }

    let mut ext = Vec::new();
    if let Some(ref f1) = spec.fuz1ck
        && !f1.is_empty()
    {
        mask |= 0x04;
        let mut buf = [0u8; 16];
        let n = f1.len().min(16);
        buf[..n].copy_from_slice(&f1[..n]);
        ext.extend_from_slice(&buf);
    }
    if let Some(ref f2) = spec.fuz2ck
        && !f2.is_empty()
    {
        mask |= 0x08;
        let mut buf = [0u8; 16];
        let n = f2.len().min(16);
        buf[..n].copy_from_slice(&f2[..n]);
        ext.extend_from_slice(&buf);
    }
    if let Some(br) = spec.brand
        && !br.is_empty()
    {
        mask |= 0x10;
        let bb = br.as_bytes();
        ext.extend_from_slice(&(bb.len() as u16).to_be_bytes());
        ext.extend_from_slice(bb);
    }

    base[7] = mask;
    let dcclen = spec.dcclen.unwrap_or((44 + ext.len()) as u16);
    base[0..2].copy_from_slice(&dcclen.to_be_bytes());

    let mut out = Vec::with_capacity(44 + ext.len() + payload_bytes.len());
    out.extend_from_slice(&base);
    out.extend_from_slice(&ext);
    out.extend_from_slice(payload_bytes);
    out
}
