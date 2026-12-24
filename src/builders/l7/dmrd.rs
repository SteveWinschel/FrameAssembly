//! MMDVM Homebrew DMR Protocol (`dmrd`) Layer 7 wire payload builder.
//!
//! Standard: MMDVM Homebrew Repeater Protocol (<https://github.com/g4klx/MMDVMHost>).

use alloc::vec::Vec;

use crate::ast::DmrdSpec;
use crate::builders::WireContext;

/// Builds a `dmrd` wire payload from `spec` and `payload_bytes`.
pub fn build_dmrd_payload(
    _ctx: &WireContext<'_>,
    spec: &DmrdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut magic = *b"DMRD";
    let mb = spec.magic.unwrap_or("DMRD").as_bytes();
    if mb.len() == 4 {
        magic.copy_from_slice(mb);
    }
    let srcid = spec.srcid.unwrap_or(0x123456).to_be_bytes();
    let dstid = spec.dstid.unwrap_or(91).to_be_bytes();
    let mut out = Vec::with_capacity(55 + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.push(spec.seqno.unwrap_or(1));
    out.extend_from_slice(&srcid[1..4]);
    out.extend_from_slice(&dstid[1..4]);
    out.extend_from_slice(&spec.rptrid.unwrap_or(123_456).to_be_bytes());
    out.push(spec.bits.unwrap_or(0));
    out.extend_from_slice(&spec.streamid.unwrap_or(0xABCD_EF01).to_be_bytes());
    out.extend_from_slice(&[0u8; 33]);
    out.push(spec.ber.unwrap_or(0));
    out.push(spec.rssi.unwrap_or(80));
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
