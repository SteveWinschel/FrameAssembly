//! SeedLink Seismology Waveform Streaming (`seedlink`) reverse decompiler.
//!
//! Standard: GEOFON SeedLink v3.1 Spec (<https://www.seiscomp.de/doc/apps/seedlink.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `seedlink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_seedlink(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::seedlink::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Seedlink,
            tokens: String::from("seedlink"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
