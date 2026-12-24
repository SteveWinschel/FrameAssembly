//! DMTF DSP0274 SPDM over MCTP (`spdm`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an SPDM (`msgtype = 0x05`) payload over MCTP.
pub(crate) fn dissect_spdm(mctp: &[u8]) -> Option<ProtocolDissection> {
    if mctp.len() < 9 || mctp[0] != 0x01 || (mctp[4] & 0x7F) != 0x05 {
        return None;
    }
    let mut t = String::from("spdm");
    push_if(&mut t, "dsteid", mctp[1], 10);
    push_if(&mut t, "srceid", mctp[2], 11);
    push_if(&mut t, "spdmver", mctp[5], 0x10);
    push_if(&mut t, "reqcode", mctp[6], 0x84);
    push_if(&mut t, "param1", mctp[7], 0);
    push_if(&mut t, "param2", mctp[8], 0);
    Some(sd(Protocol::Spdm, t, mctp[9..].to_vec()))
}
