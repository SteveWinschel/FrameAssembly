//! iPerf2 Packet Data (`iperf2`) reverse decompiler.
//!
//! Standard: iPerf 2.x Wire Header Format (default TCP/UDP 5001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `iperf2` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iperf2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let seqnum = c_be_u32(payload, 0)? as i32;
    let sec = c_be_u32(payload, 4)?;
    let usec = c_be_u32(payload, 8)?;
    if !(1_500_000_000..=2_500_000_000).contains(&sec) || usec >= 1_000_000 {
        return None;
    }

    let mut t = String::from("iperf2");
    push_if(&mut t, "seqnum", seqnum, 1);
    push_if(&mut t, "sec", sec, 1_700_000_000);
    push_if(&mut t, "usec", usec, 123_456);
    let end = if payload.len() >= 48 {
        push_if(&mut t, "flags", c_be_u32(payload, 12)?, 0);
        push_if(&mut t, "numthreads", c_be_u32(payload, 16)?, 0);
        push_if(&mut t, "clientport", c_be_u32(payload, 20)?, 0);
        push_if(&mut t, "buflen", c_be_u32(payload, 24)?, 0);
        push_if(&mut t, "bandwidth", c_be_u32(payload, 28)?, 0);
        push_if(&mut t, "amount", c_be_u32(payload, 32)? as i32, 0);
        48
    } else {
        12
    };
    Some(sd(
        Protocol::Iperf2,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
