//! AUTOSAR UDP Network Management (`autosarnm`) reverse decompiler.
//!
//! Standard: AUTOSAR Specification of UDP Network Management.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `autosarnm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_autosarnm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let nodeid = *payload.first()?;
    let cbv = *payload.get(1)?;
    let userdata = payload.get(2..).unwrap_or(&[]);

    let mut t = String::from("autosarnm");
    push_if(&mut t, "nodeid", nodeid, 1);
    push_if(&mut t, "cbv", cbv, 0);
    push_bytes_if(
        &mut t,
        "userdata",
        userdata,
        crate::builders::l7::autosarnm::DEFAULT_USERDATA,
    );
    Some(sd(Protocol::Autosarnm, t, Vec::new()))
}
