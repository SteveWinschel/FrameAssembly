//! Neo4j Bolt Graph Database Protocol (`bolt`) reverse decompiler.
//!
//! Standard: Neo4j Bolt Protocol v5 Spec (<https://neo4j.com/docs/bolt/current/bolt/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `bolt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bolt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 || c_be_u32(payload, 0)? != 0x6060_B017 {
        return None;
    }
    let mut t = String::from("bolt");
    push_if(&mut t, "ver1", c_be_u32(payload, 4)?, 0x0405);
    push_if(&mut t, "ver2", c_be_u32(payload, 8)?, 5);
    push_if(&mut t, "ver3", c_be_u32(payload, 12)?, 4);
    push_if(&mut t, "ver4", c_be_u32(payload, 16)?, 0);
    Some(sd(
        Protocol::Bolt,
        t,
        payload.get(20..).unwrap_or(&[]).to_vec(),
    ))
}
