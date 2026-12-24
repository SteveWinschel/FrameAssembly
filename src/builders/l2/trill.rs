//! IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`) Layer 2 wire builder.
//!
//! Standard: RFC 6325.

use crate::ast::TrillSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `trill` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x20, 0x00, 0x02, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x54, 0x97,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x0c, 0x29, 0x3a,
    0x54, 0x45, 0x53, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

/// Builds a `trill` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_trill_frame(
    ctx: &WireContext<'_>,
    spec: &TrillSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = u16::from(spec.version.unwrap_or(0) & 0x03);
    let res = u16::from(spec.reserved.unwrap_or(0) & 0x03);
    let mbit = u16::from(spec.multidest.unwrap_or(false));
    let chb = spec.chb.unwrap_or(false);
    let ce2e = spec.ce2e.unwrap_or(false);
    let mut optlen = spec.optlen.unwrap_or(0) & 0x1F;
    if optlen == 0 && (chb || ce2e) {
        optlen = 1;
    }
    let hop = u16::from(spec.hopcount.unwrap_or(32) & 0x3F);
    let egress = spec.egressnick.unwrap_or(2);
    let ingress = spec.ingressnick.unwrap_or(1);
    let inner_dst = spec
        .innerdstmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let inner_src = spec
        .innersrcmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let cvlan = spec.cvlan.unwrap_or(0);
    let inner_et = spec.innerethertype.unwrap_or(0x0800);
    let w0 = (ver << 14) | (res << 12) | (mbit << 11) | (u16::from(optlen) << 6) | hop;
    let mut body = Vec::with_capacity(66 + usize::from(optlen) * 4 + payload_bytes.len());
    body.extend_from_slice(&w0.to_be_bytes());
    body.extend_from_slice(&egress.to_be_bytes());
    body.extend_from_slice(&ingress.to_be_bytes());
    if optlen > 0 {
        let mut opt_first = 0u8;
        if chb {
            opt_first |= 0x80;
        }
        if ce2e {
            opt_first |= 0x40;
        }
        body.push(opt_first);
        body.resize(body.len() + usize::from(optlen) * 4 - 1, 0);
    }
    let inner_start = body.len();
    body.extend_from_slice(&inner_dst);
    body.extend_from_slice(&inner_src);
    if cvlan != 0 {
        body.extend_from_slice(&0x8100u16.to_be_bytes());
        body.extend_from_slice(&(cvlan & 0x0FFF).to_be_bytes());
    }
    body.extend_from_slice(&inner_et.to_be_bytes());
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
        0x22F3,
        &body,
    ))
}
