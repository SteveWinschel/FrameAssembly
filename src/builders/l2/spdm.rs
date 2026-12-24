//! DMTF DSP0274 Security Protocol and Data Model (`spdm`) builder over `LINUX_SLL2`.

use alloc::vec::Vec;

use crate::ast::SpdmSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Builds a `LINUX_SLL2`-encapsulated `spdm` (`msgtype = 0x05`) frame.
pub fn build_spdm_frame(
    _ctx: &WireContext<'_>,
    spec: &SpdmSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let dst_eid = spec.dsteid.unwrap_or(10);
    let src_eid = spec.srceid.unwrap_or(11);
    let ver = spec.spdmver.unwrap_or(0x10);
    let reqcode = spec.reqcode.unwrap_or(0x84);
    let param1 = spec.param1.unwrap_or(0);
    let param2 = spec.param2.unwrap_or(0);
    let mut mctp = Vec::with_capacity(9 + payload_bytes.len());
    mctp.extend_from_slice(&[
        0x01, dst_eid, src_eid, 0xC8, 0x05, ver, reqcode, param1, param2,
    ]);
    mctp.extend_from_slice(payload_bytes);
    Ok(super::mctp::wrap_sll2_mctp_frame(dst_eid, &mctp))
}
