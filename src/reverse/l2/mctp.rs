//! DMTF DSP0236 MCTP base transport (`mctp`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an MCTP payload (`bytes[0] == 0x01`, `msgtype` at `bytes[4] & 0x7F`).
pub(crate) fn dissect_mctp(mctp: &[u8]) -> Option<ProtocolDissection> {
    if mctp.len() < 5 || mctp[0] != 0x01 {
        return None;
    }
    let dst_eid = mctp[1];
    let src_eid = mctp[2];
    let flags = mctp[3];
    let som = (flags & 0x80) != 0;
    let eom = (flags & 0x40) != 0;
    let pktseq = (flags >> 4) & 0x03;
    let to = (flags & 0x08) != 0;
    let tag = flags & 0x07;
    let ic = (mctp[4] & 0x80) != 0;
    let msgtype = mctp[4] & 0x7F;
    let body = &mctp[5..];

    let mut t = String::from("mctp");
    push_if(&mut t, "dsteid", dst_eid, 10);
    push_if(&mut t, "srceid", src_eid, 11);
    if !som {
        t.push_str(" som 0");
    }
    if !eom {
        t.push_str(" eom 0");
    }
    push_if(&mut t, "pktseq", pktseq, 0);
    if !to {
        t.push_str(" to 0");
    }
    push_if(&mut t, "tag", tag, 0);
    if ic {
        t.push_str(" ic");
    }
    push_if(
        &mut t,
        "msgtype",
        msgtype,
        crate::builders::l2::mctp::DEFAULT_MSGTYPE,
    );
    let residual = if body == [0x01, 0x02, 0x03, 0x04] {
        alloc::vec::Vec::new()
    } else {
        body.to_vec()
    };
    Some(sd(Protocol::Mctp, t, residual))
}
