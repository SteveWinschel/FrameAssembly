//! RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP (`rdmap`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::RdmapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::crc32c;

/// Builds an iWARP MPA FPDU carrying DDP + RDMAP headers and optional Castagnoli CRC-32C.
pub fn build_rdmap_payload(
    _ctx: &WireContext<'_>,
    spec: &RdmapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let tagged = spec.tagged.unwrap_or(false);
    let last = spec.last.unwrap_or(true);
    let ddpver = spec.ddpver.unwrap_or(1) & 0x03;
    let opcode = spec.opcode.unwrap_or(3) & 0x0F;
    let ctrl = (u8::from(tagged) << 7) | (u8::from(last) << 6) | ddpver;
    let body: &[u8] = if payload_bytes.is_empty() {
        b"abcd"
    } else {
        payload_bytes
    };
    let mut ddp = Vec::with_capacity(16 + body.len());
    ddp.push(ctrl);
    ddp.push(0x40 | opcode); // RDMA version 1 (01) + opcode
    if tagged {
        ddp.extend_from_slice(&spec.stag.unwrap_or(0).to_be_bytes());
        ddp.extend_from_slice(&spec.offset.unwrap_or(0).to_be_bytes());
    } else {
        ddp.extend_from_slice(&0u16.to_be_bytes()); // reserved
        ddp.extend_from_slice(&spec.qn.unwrap_or(0).to_be_bytes());
        ddp.extend_from_slice(&spec.msn.unwrap_or(1).to_be_bytes());
        ddp.extend_from_slice(&spec.mo.unwrap_or(0).to_be_bytes());
    }
    ddp.extend_from_slice(body);

    let mut fpdu = Vec::with_capacity(2 + ddp.len() + 3 + 4);
    let ulp_len = u16::try_from(ddp.len()).unwrap_or(u16::MAX);
    fpdu.extend_from_slice(&ulp_len.to_be_bytes());
    fpdu.extend_from_slice(&ddp);
    let pad = (4 - (fpdu.len() % 4)) % 4;
    fpdu.resize(fpdu.len() + pad, 0);
    if spec.crc.unwrap_or(true) {
        let crc = crc32c(&fpdu);
        fpdu.extend_from_slice(&crc.to_le_bytes());
    }
    fpdu
}
