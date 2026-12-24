//! DMTF DSP0240 Platform Level Data Model (`pldm`) builder over `LINUX_SLL2`.

use alloc::vec::Vec;

use crate::ast::PldmSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Builds a `LINUX_SLL2`-encapsulated `pldm` (`msgtype = 0x01`) frame.
pub fn build_pldm_frame(
    _ctx: &WireContext<'_>,
    spec: &PldmSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let dst_eid = spec.dsteid.unwrap_or(10);
    let src_eid = spec.srceid.unwrap_or(11);
    let rq = u8::from(spec.rq.unwrap_or(true));
    let dgram = u8::from(spec.dgram.unwrap_or(false));
    let instid = spec.instid.unwrap_or(0) & 0x1F;
    let hdr_b0 = (rq << 7) | (dgram << 6) | instid;
    let pldmtype = spec.pldmtype.unwrap_or(0) & 0x3F;
    let cmd = spec.cmd.unwrap_or(0x02);
    let mut mctp = Vec::with_capacity(9 + payload_bytes.len());
    mctp.extend_from_slice(&[0x01, dst_eid, src_eid, 0xC8, 0x01, hdr_b0, pldmtype, cmd]);
    if let Some(cc) = spec.compcode {
        mctp.push(cc);
    }
    mctp.extend_from_slice(payload_bytes);
    Ok(super::mctp::wrap_sll2_mctp_frame(dst_eid, &mctp))
}
