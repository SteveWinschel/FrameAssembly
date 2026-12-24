//! UFTP v4 Multicast File Transfer (`uftp4`) reverse decompiler.
//!
//! Standard: UFTP v4 Protocol Specification (IANA UDP 1044).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `uftp4` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uftp4(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 || payload.first() != Some(&0x40) {
        return None;
    }
    let func = *payload.get(1)?;
    let uftpseq = c_be_u16(payload, 2)?;
    let srcid = c_be_u32(payload, 4)?;
    let groupid = c_be_u32(payload, 8)?;
    let groupinst = *payload.get(12)?;
    let grtt = *payload.get(13)?;
    let groupsize = c_be_u16(payload, 14)?;
    let hlen = *payload.get(21)?;
    let flags = *payload.get(22)?;
    let cctype = *payload.get(23)?;
    let robust = *payload.get(24)?;
    let bodyhex = payload.get(40..)?;

    let mut tokens = String::from("uftp4");
    push_if(&mut tokens, "func", func, 1);
    push_if(&mut tokens, "uftpseq", uftpseq, 16);
    push_if(&mut tokens, "srcid", srcid, 167_772_161);
    push_if(&mut tokens, "groupid", groupid, 1);
    push_if(&mut tokens, "groupinst", groupinst, 0);
    push_if(&mut tokens, "grtt", grtt, 0);
    push_if(&mut tokens, "groupsize", groupsize, 0);
    push_if(&mut tokens, "hlen", hlen, 10);
    push_if(&mut tokens, "flags", flags, 0);
    if robust != 0 {
        push_if(&mut tokens, "robust", robust, 20);
    }
    push_if(&mut tokens, "cctype", cctype, 0);
    push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Uftp4,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
