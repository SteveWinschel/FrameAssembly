//! RELOAD Framing Protocol (RFC 6940) (`reloadframing`) wire payload builder.
//!
//! Standard: RFC 6940 Section 5.6 (RELOAD Framing, IANA TCP/UDP 6084).

use alloc::vec::Vec;

use crate::ast::ReloadframingSpec;
use crate::builders::WireContext;

/// Default zero-modifier `reloadframing` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x81, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];

/// Builds a `reloadframing` wire payload from `spec` and `payload_bytes`.
pub fn build_reloadframing_payload(
    _ctx: &WireContext<'_>,
    spec: &ReloadframingSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ReloadframingSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let frametype = spec.frametype.unwrap_or(129);
    let frameseq = spec.frameseq.unwrap_or(1);
    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push(frametype);
    out.extend_from_slice(&frameseq.to_be_bytes());

    if frametype == 128 {
        let token = spec.token.unwrap_or(3_527_756_879);
        let overlay = spec.overlay.unwrap_or(0);
        let configseq = spec.configseq.unwrap_or(0);
        let hopttl = spec.hopttl.unwrap_or(0);
        let fragflags = spec.fragflags.unwrap_or(0);
        let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);

        let mut msg = Vec::with_capacity(16 + bodyhex.len());
        msg.extend_from_slice(&token.to_be_bytes());
        msg.extend_from_slice(&overlay.to_be_bytes());
        msg.extend_from_slice(&configseq.to_be_bytes());
        msg.push(hopttl);
        msg.push(0);
        msg.extend_from_slice(&fragflags.to_be_bytes());
        msg.extend_from_slice(bodyhex);

        if let Some(dlen) = spec.datalen
            && (dlen as usize) > msg.len()
            && (dlen as usize) <= 65536
        {
            msg.resize(dlen as usize, 0);
        }
        let len_bytes = (msg.len() as u32).to_be_bytes();
        out.extend_from_slice(&len_bytes[1..4]);
        out.extend_from_slice(&msg);
    } else {
        out.extend_from_slice(&spec.received.unwrap_or(0).to_be_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}
