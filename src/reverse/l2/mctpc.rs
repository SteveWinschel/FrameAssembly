//! DMTF DSP0236 Section 12 MCTP Control (`mctpc`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an MCTP Control (`msgtype = 0x00`) payload.
pub(crate) fn dissect_mctpc(mctp: &[u8]) -> Option<ProtocolDissection> {
    if mctp.len() < 7 || mctp[0] != 0x01 || (mctp[4] & 0x7F) != 0x00 {
        return None;
    }
    let dst_eid = mctp[1];
    let src_eid = mctp[2];
    let rq = (mctp[5] & 0x80) != 0;
    let dgram = (mctp[5] & 0x40) != 0;
    let instid = mctp[5] & 0x1F;
    let cmd = mctp[6];
    let mut t = String::from("mctpc");
    push_if(&mut t, "dsteid", dst_eid, 10);
    push_if(&mut t, "srceid", src_eid, 11);
    if !rq {
        t.push_str(" rq 0");
    }
    if dgram {
        t.push_str(" dgram");
    }
    push_if(&mut t, "instid", instid, 0);
    push_if(&mut t, "cmd", cmd, 0x02);
    let residual = if !rq && let Some(&cc) = mctp.get(7) {
        let _ = core::fmt::Write::write_fmt(&mut t, format_args!(" compcode {cc}"));
        mctp.get(8..).unwrap_or(&[]).to_vec()
    } else {
        mctp.get(7..).unwrap_or(&[]).to_vec()
    };
    Some(sd(Protocol::Mctpc, t, residual))
}
