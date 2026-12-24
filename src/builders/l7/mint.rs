//! Media Independent Network Transport (MINT) (`mint`) wire payload builder.
//!
//! Standard: Motorola/Extreme MINT (UDP `24576`/`24577`).

use crate::ast::MintSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default 8-byte zero control field.
const DEFAULT_CTRL: &[u8] = &[0; 8];

/// Builds a `mint` wire payload from `spec` and `payload_bytes`.
pub fn build_mint_payload(
    _ctx: &WireContext<'_>,
    spec: &MintSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hdrunk1 = spec.hdrunk1.unwrap_or(0);
    let mintttl = spec.mintttl.unwrap_or(1);
    let hdrunk2 = spec.hdrunk2.unwrap_or(1);
    let dstid = spec.dstid.unwrap_or(0x1122_3344);
    let srcid = spec.srcid.unwrap_or(0x5566_7788);
    let mdstport = spec.mdstport.unwrap_or(0);
    let msrcport = spec.msrcport.unwrap_or(0);
    let ctrl = spec.ctrl.as_deref().unwrap_or(DEFAULT_CTRL);

    let mut out = Vec::with_capacity(16 + ctrl.len() + payload_bytes.len());
    out.push(hdrunk1);
    out.push(mintttl);
    out.extend_from_slice(&hdrunk2.to_be_bytes());
    out.extend_from_slice(&dstid.to_be_bytes());
    out.extend_from_slice(&srcid.to_be_bytes());
    out.extend_from_slice(&mdstport.to_be_bytes());
    out.extend_from_slice(&msrcport.to_be_bytes());
    if spec.vlanid.is_some() || spec.flags.is_some() {
        let mut c = [0u8; 8];
        for (i, b) in ctrl.iter().take(8).enumerate() {
            c[i] = *b;
        }
        let v = (spec.vlanid.unwrap_or(0) & 0x0FFF).to_be_bytes();
        c[0] = v[0];
        c[1] = v[1];
        c[2] = spec.flags.unwrap_or(0);
        out.extend_from_slice(&c);
    } else {
        out.extend_from_slice(ctrl);
    }
    out.extend_from_slice(payload_bytes);
    out
}
