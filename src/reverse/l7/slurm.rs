//! Slurm Workload Manager RPC Header (`slurm`) reverse decompiler.
//!
//! Standard: Slurm Open-Source Protocol (<https://github.com/SchedMD/slurm/blob/master/src/common/slurm_protocol_pack.c>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Attempts to dissect a `slurm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_slurm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let frame_len = c_be_u32(payload, 0)?;
    let expected_frame = u32::try_from(payload.len().checked_sub(4)?).ok()?;
    if frame_len != expected_frame {
        return None;
    }
    let version = c_be_u16(payload, 4)?;
    let flags = c_be_u16(payload, 6)?;
    let msgtype = c_be_u16(payload, 8)?;
    let bodylen = c_be_u32(payload, 10)?;
    let body = payload.get(14..)?;
    let default_bodylen = u32::try_from(body.len()).unwrap_or(u32::MAX);
    if bodylen != default_bodylen && !(0x2000..=0x3000).contains(&version) {
        return None;
    }

    let mut tokens = String::from("slurm");
    push_hex(&mut tokens, "version", u64::from(version), 0x2600, 4);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 4);
    push_if(&mut tokens, "msgtype", msgtype, 1008);
    push_if(&mut tokens, "bodylen", bodylen, default_bodylen);
    push_bytes_if(&mut tokens, "body", body, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Slurm,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
