//! Apache Hadoop HDFS RPC (`hdfs`) reverse decompiler.
//!
//! Standard: Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `hdfs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hdfs(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::hdfs::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Hdfs,
            tokens: String::from("hdfs"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
