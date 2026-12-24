//! HomePlug 1.0 Powerline MAC Management (`homeplug`) Layer 2 wire builder.
//!
//! Standard: HomePlug 1.0 Specification.

use crate::ast::HomeplugSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `homeplug` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_homeplug_frame(
    ctx: &WireContext<'_>,
    spec: &HomeplugSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let nummme = spec.nummme.unwrap_or(1) & 0x0F;
    let mctrlres = spec.mctrlres.unwrap_or(0) & 0x0F;
    let mev = spec.mev.unwrap_or(0) & 0x07;
    let mmtype = spec.mmtype.unwrap_or(0) & 0x1F;
    let mel = spec.mel.unwrap_or(1);
    let tone = spec.tone.unwrap_or(0);
    let txrate = spec.txrate.unwrap_or(0);
    let rxrate = spec.rxrate.unwrap_or(0);
    let netflag = spec.netflag.unwrap_or(false);
    let keytype = spec.keytype.unwrap_or(0);
    let padlen = spec.padlen.unwrap_or(42);
    let mut body = Vec::with_capacity(usize::from(padlen) + 10 + payload_bytes.len());
    body.push((mctrlres << 4) | nummme);
    body.push((mev << 5) | mmtype);
    body.push(mel);
    body.push(tone);
    if txrate != 0 || rxrate != 0 || netflag || keytype != 0 {
        body.push(txrate);
        body.push(rxrate);
        body.push(u8::from(netflag));
        body.push(keytype);
    }
    let target = 4usize + usize::from(padlen);
    if body.len() < target {
        body.resize(target, 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x887B,
        &body,
    ))
}
