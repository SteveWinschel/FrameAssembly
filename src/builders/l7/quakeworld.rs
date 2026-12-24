//! QuakeWorld Game Protocol (`quakeworld`) wire payload builder.
//!
//! Standard: id Software QuakeWorld UDP Protocol (UDP 27500).

use alloc::vec::Vec;

use crate::ast::QuakeworldSpec;
use crate::builders::WireContext;

/// Default zero-modifier `quakeworld` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0x71, 0x00];

/// Builds a `quakeworld` wire payload from `spec` and `payload_bytes`.
pub fn build_quakeworld_payload(
    _ctx: &WireContext<'_>,
    spec: &QuakeworldSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == QuakeworldSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let is_connless = spec.connectionless
        || (spec.qseq.is_none()
            && !spec.qrel
            && spec.qack.is_none()
            && !spec.qackrel
            && spec.qport.is_none());

    let extra = spec.bodyhex.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(24 + extra.len() + payload_bytes.len());
    if is_connless {
        out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        out.push(spec.svcbyte.unwrap_or(b'q'));
        if let Some(cmd) = spec.cmdtext
            && !cmd.is_empty()
        {
            out.extend_from_slice(cmd.as_bytes());
        }
        if let Some(ui) = spec.userinfo
            && !ui.is_empty()
        {
            if spec.cmdtext.is_some_and(|c| !c.is_empty()) {
                out.push(b' ');
            }
            out.extend_from_slice(ui.as_bytes());
        }
        out.push(0);
    } else {
        let seq = (u32::from(spec.qrel) << 31) | (spec.qseq.unwrap_or(1) & 0x7fff_ffff);
        let ack = (u32::from(spec.qackrel) << 31) | (spec.qack.unwrap_or(0) & 0x7fff_ffff);
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ack.to_le_bytes());
        out.extend_from_slice(&spec.qport.unwrap_or(12_345).to_le_bytes());
    }
    out.extend_from_slice(extra);
    out.extend_from_slice(payload_bytes);
    out
}
