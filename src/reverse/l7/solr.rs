//! Apache Solr HTTP Query/Update API (`solr`) reverse decompiler.
//!
//! Standard: Apache Solr Reference Guide (<https://solr.apache.org/guide/solr/latest/query-guide/common-query-parameters.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `solr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_solr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::solr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Solr,
            tokens: String::from("solr"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
