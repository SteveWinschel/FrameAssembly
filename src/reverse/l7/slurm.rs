//! Slurm Workload Manager RPC Header (`slurm`) reverse decompiler.
//!
//! Standard: Slurm Open-Source Protocol (<https://github.com/SchedMD/slurm/blob/master/src/common/slurm_protocol_pack.c>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `slurm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_slurm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::slurm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Slurm,
            tokens: String::from("slurm"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
