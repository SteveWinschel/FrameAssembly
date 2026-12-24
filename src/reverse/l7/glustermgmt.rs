//! GlusterD Management RPC (`glustermgmt`) reverse decompiler.
//!
//! Standard: GlusterFS XDR/ONC-RPC Spec.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::glustermgmt::{
    DEFAULT_BODY, DEFAULT_PROC, DEFAULT_PROG, DEFAULT_VERS, DEFAULT_XID, TCP_RM,
};
use crate::reverse::carriers::{c_be_u32, parse_onc_rpc_v2_call, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `glustermgmt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_glustermgmt(payload: &[u8]) -> Option<ProtocolDissection> {
    let rm = c_be_u32(payload, 0)?;
    let msg_len = u32::try_from(payload.len().checked_sub(4)?).ok()?;
    if rm != (0x8000_0000u32 | msg_len) {
        return None;
    }
    let (xid, prog, vers, proc_num, body) = parse_onc_rpc_v2_call(payload, TCP_RM)?;
    let cred_flavor = c_be_u32(payload, 28)?;
    if prog != DEFAULT_PROG || payload.get(32..44) != Some([0u8; 12].as_slice()) {
        return None;
    }
    let default_xid_bytes = DEFAULT_XID.to_be_bytes();
    let xid_bytes = xid.to_be_bytes();
    let default_args = DEFAULT_BODY.get(44..).unwrap_or(&[]);

    let mut tokens = String::from("glustermgmt");
    push_bytes_if(&mut tokens, "xid", &xid_bytes, &default_xid_bytes);
    push_if(&mut tokens, "vers", vers, DEFAULT_VERS);
    push_if(&mut tokens, "proc", proc_num, DEFAULT_PROC);
    push_if(&mut tokens, "credflavor", cred_flavor, 0);
    push_bytes_if(&mut tokens, "argshex", body, default_args);
    Some(ProtocolDissection {
        protocol: Protocol::Glustermgmt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
