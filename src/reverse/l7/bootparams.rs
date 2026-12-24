//! ONC-RPC Boot Parameters (bootparamd) (`bootparams`) reverse decompiler.
//!
//! Standard: Sun Diskless Boot / IANA RPC 100026.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::bootparams::{
    DEFAULT_BODY, DEFAULT_PROC, DEFAULT_PROG, DEFAULT_VERS, DEFAULT_XID, TCP_RM,
};
use crate::reverse::carriers::{c_be_u32, parse_onc_rpc_v2_call, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `bootparams` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bootparams(payload: &[u8]) -> Option<ProtocolDissection> {
    let (xid, prog, vers, proc_num, body) = parse_onc_rpc_v2_call(payload, TCP_RM)?;
    let cred_flavor = c_be_u32(payload, 24)?;
    if prog != DEFAULT_PROG || payload.get(28..40) != Some([0u8; 12].as_slice()) {
        return None;
    }
    let default_xid_bytes = DEFAULT_XID.to_be_bytes();
    let xid_bytes = xid.to_be_bytes();
    let default_args = DEFAULT_BODY.get(40..).unwrap_or(&[]);

    let mut tokens = String::from("bootparams");
    push_bytes_if(&mut tokens, "xid", &xid_bytes, &default_xid_bytes);
    push_if(&mut tokens, "vers", vers, DEFAULT_VERS);
    push_if(&mut tokens, "proc", proc_num, DEFAULT_PROC);
    push_if(&mut tokens, "credflavor", cred_flavor, 0);
    push_bytes_if(&mut tokens, "argshex", body, default_args);
    Some(ProtocolDissection {
        protocol: Protocol::Bootparams,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
