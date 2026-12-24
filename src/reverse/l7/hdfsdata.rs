//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) reverse decompiler.
//!
//! Standard: Apache Hadoop HDFS DataTransferProtocol (TCP 50010).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `hdfsdata` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hdfsdata(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::hdfsdata::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Hdfsdata,
            tokens: String::from("hdfsdata"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
