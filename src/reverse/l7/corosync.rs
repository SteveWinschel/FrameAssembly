//! Corosync Totemnet Cluster Transport (`corosync`) reverse decompiler.
//!
//! Standard: Corosync Totemnet Security Header Protocol (UDP 5404-5405).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `corosync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_corosync(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 38 {
        return None;
    }
    let hashdigest = payload.get(0..20)?;
    let salt = payload.get(20..36)?;
    let cryptotype = *payload.get(36)?;
    let cryptokey = *payload.get(37)?;
    let body = payload.get(38..).unwrap_or(&[]);

    let mut t = String::from("corosync");
    push_bytes_if(
        &mut t,
        "hashdigest",
        hashdigest,
        crate::builders::l7::corosync::DEFAULT_DIGEST,
    );
    push_bytes_if(
        &mut t,
        "salt",
        salt,
        crate::builders::l7::corosync::DEFAULT_SALT,
    );
    push_if(&mut t, "cryptotype", cryptotype, 1);
    push_if(&mut t, "cryptokey", cryptokey, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(Protocol::Corosync, t, Vec::new()))
}
