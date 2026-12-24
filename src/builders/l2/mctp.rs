//! DMTF DSP0236 Management Component Transport Protocol (`mctp`) builder over `LINUX_SLL2`.

use alloc::vec::Vec;

use crate::ast::MctpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default MCTP message type for raw `mctp` frames (`0x7E` Vendor-Defined PCI).
pub(crate) const DEFAULT_MSGTYPE: u8 = 0x7E;

/// Wraps an MCTP payload in a 20-byte `LINUX_SLL2` (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) header.
pub(crate) fn wrap_sll2_mctp_frame(dst_eid: u8, mctp_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + mctp_bytes.len());
    out.extend_from_slice(&0x00FAu16.to_be_bytes()); // ETH_P_MCTP
    out.extend_from_slice(&[0x00, 0x00]); // reserved
    out.extend_from_slice(&1u32.to_be_bytes()); // ifindex
    out.extend_from_slice(&290u16.to_be_bytes()); // ARPHRD_MCTP
    out.push(0x00); // packet_type (HOST)
    out.push(0x01); // addr_len = 1 (EID)
    out.extend_from_slice(&[dst_eid, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(mctp_bytes);
    out
}

/// Builds a `LINUX_SLL2`-encapsulated `mctp` frame from `spec` and `payload_bytes`.
pub fn build_mctp_frame(
    _ctx: &WireContext<'_>,
    spec: &MctpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let dst_eid = spec.dsteid.unwrap_or(10);
    let src_eid = spec.srceid.unwrap_or(11);
    let som = u8::from(spec.som.unwrap_or(true));
    let eom = u8::from(spec.eom.unwrap_or(true));
    let pktseq = spec.pktseq.unwrap_or(0) & 0x03;
    let to = u8::from(spec.to.unwrap_or(true));
    let tag = spec.tag.unwrap_or(0) & 0x07;
    let flags = (som << 7) | (eom << 6) | (pktseq << 4) | (to << 3) | tag;
    let ic = u8::from(spec.ic.unwrap_or(false));
    let msgtype = spec.msgtype.unwrap_or(DEFAULT_MSGTYPE) & 0x7F;
    let body: &[u8] = if payload_bytes.is_empty() {
        &[0x01, 0x02, 0x03, 0x04]
    } else {
        payload_bytes
    };
    let mut mctp = Vec::with_capacity(5 + body.len());
    mctp.extend_from_slice(&[0x01, dst_eid, src_eid, flags, (ic << 7) | msgtype]);
    mctp.extend_from_slice(body);
    Ok(wrap_sll2_mctp_frame(dst_eid, &mctp))
}
