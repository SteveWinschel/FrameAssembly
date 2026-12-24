//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) reverse decompiler.
//!
//! Standard: Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ocfs2` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocfs2(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ocfs2::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ocfs2,
            tokens: String::from("ocfs2"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
