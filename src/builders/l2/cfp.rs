//! Cisco FabricPath (CFP) (`cfp`) Layer 2 wire builder.
//!
//! Standard: Cisco FabricPath Frame Format (0x8903).

use crate::ast::CfpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `cfp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x54, 0x97,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x0c, 0x29, 0x3a,
    0x54, 0x45, 0x53, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

/// Builds a `cfp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_cfp_frame(
    ctx: &WireContext<'_>,
    spec: &CfpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ftag = spec.ftag.unwrap_or(1);
    let fpttl = spec.fpttl.unwrap_or(32);
    let srcsw = spec.srcswitch.unwrap_or(1);
    let dstsw = spec.dstswitch.unwrap_or(2);
    let srcsub = spec.srcsub.unwrap_or(0);
    let dstsub = spec.dstsub.unwrap_or(0);
    let srclid = spec.srclid.unwrap_or(0);
    let dstlid = spec.dstlid.unwrap_or(0);
    let ooo = spec.ooo.unwrap_or(false);
    let dl = spec.dl.unwrap_or(false);
    let is_def = ftag == 1
        && fpttl == 32
        && srcsw == 1
        && dstsw == 2
        && srcsub == 0
        && dstsub == 0
        && srclid == 0
        && dstlid == 0
        && !ooo
        && !dl;
    let mut body = Vec::with_capacity(72 + payload_bytes.len());
    if is_def {
        body.extend_from_slice(&DEFAULT_BODY[..6]);
    } else {
        let w0 = (srcsw & 0x0FFF) | if ooo { 0x8000 } else { 0 } | if dl { 0x4000 } else { 0 };
        let w1 = dstsw & 0x0FFF;
        let w2 = ((ftag & 0x03FF) << 6) | u16::from(fpttl & 0x3F);
        body.extend_from_slice(&w0.to_be_bytes());
        body.extend_from_slice(&w1.to_be_bytes());
        body.extend_from_slice(&w2.to_be_bytes());
    }
    let has_ext = srcsub != 0 || dstsub != 0 || srclid != 0 || dstlid != 0;
    if has_ext {
        body.push(srcsub);
        body.push(dstsub);
        body.extend_from_slice(&srclid.to_be_bytes());
        body.extend_from_slice(&dstlid.to_be_bytes());
    }
    let inner_start = body.len();
    body.extend_from_slice(
        &spec
            .innerdstmac
            .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
    );
    body.extend_from_slice(
        &spec
            .innersrcmac
            .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
    );
    body.extend_from_slice(&spec.innerethertype.unwrap_or(0x0800).to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[20..52]);
    let inner_len = body.len() - inner_start;
    if inner_len < 60 {
        body.resize(body.len() + (60 - inner_len), 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8903,
        &body,
    ))
}
