//! DTN Asynchronous Management Protocol (`amp`) reverse decompiler.
//!
//! Standard: CCSDS/IETF DTN Asynchronous Management Protocol (UDP 4557).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `amp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_amp(payload: &[u8]) -> Option<ProtocolDissection> {
    let msgheader = *payload.first()?;
    let msgtype = *payload.get(1)?;
    if msgtype > 3 {
        return None;
    }
    let cborbody = payload.get(2..).unwrap_or(&[]);

    let mut t = String::from("amp");
    push_if(&mut t, "msgheader", msgheader, 1);
    push_if(&mut t, "msgtype", msgtype, 0);
    push_bytes_if(&mut t, "cborbody", cborbody, &[]);
    Some(sd(Protocol::Amp, t, Vec::new()))
}
