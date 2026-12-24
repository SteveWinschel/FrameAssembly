//! NVM Express Management Interface (`nvmemi`) builder over `LINUX_SLL2`.

use alloc::vec::Vec;

use crate::ast::NvmemiSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Builds a `LINUX_SLL2`-encapsulated `nvmemi` (`msgtype = 0x04`) frame.
pub fn build_nvmemi_frame(
    _ctx: &WireContext<'_>,
    spec: &NvmemiSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let dst_eid = spec.dsteid.unwrap_or(10);
    let src_eid = spec.srceid.unwrap_or(11);
    let ror = u8::from(spec.ror.unwrap_or(false));
    let nmimt = spec.nmimt.unwrap_or(1) & 0x0F;
    let csi = spec.csi.unwrap_or(0) & 0x01;
    let b0 = (ror << 7) | (nmimt << 3) | csi;
    let opcode = spec.opcode.unwrap_or(0);
    let dword0 = spec.dword0.unwrap_or(0);
    let dword1 = spec.dword1.unwrap_or(0);
    let mut mctp = Vec::with_capacity(25 + payload_bytes.len());
    mctp.extend_from_slice(&[
        0x01, dst_eid, src_eid, 0xC8, 0x04, b0, 0, 0, 0, opcode, 0, 0, 0,
    ]);
    mctp.extend_from_slice(&dword0.to_le_bytes());
    mctp.extend_from_slice(&dword1.to_le_bytes());
    mctp.extend_from_slice(&[0u8; 4]); // 4-byte reserved/MIC slot matching 20B body
    mctp.extend_from_slice(payload_bytes);
    Ok(super::mctp::wrap_sll2_mctp_frame(dst_eid, &mctp))
}
