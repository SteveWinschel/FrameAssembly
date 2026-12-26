//! Ceph Messenger v1 Protocol (`ceph`) reverse decompiler.
//!
//! Standard: Ceph msgr1 Monitor/OSD Wire Protocol (TCP 6789/6800+).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, c_le_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `ceph` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ceph(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"ceph v") {
        return None;
    }
    let nl = payload.get(..32)?.iter().position(|&b| b == b'\n')?;
    let banner_end = nl.checked_add(1)?;
    if !(9..=32).contains(&banner_end) {
        return None;
    }
    let banner = core::str::from_utf8(payload.get(..banner_end)?).ok()?;
    let addr_end = banner_end.checked_add(256)?;
    let serveraddr = payload.get(banner_end..banner_end.checked_add(128)?)?;
    let clientaddr = payload.get(banner_end.checked_add(128)?..addr_end)?;

    let mut t = String::from("ceph");
    push_str_if(
        &mut t,
        "banner",
        banner,
        crate::builders::l7::ceph::DEFAULT_BANNER,
    );
    push_bytes_if(
        &mut t,
        "serveraddr",
        serveraddr,
        crate::builders::l7::ceph::DEFAULT_ADDR,
    );
    push_bytes_if(
        &mut t,
        "clientaddr",
        clientaddr,
        crate::builders::l7::ceph::DEFAULT_ADDR,
    );

    let mut end = addr_end;
    if let Some(blk) = payload.get(addr_end..addr_end.checked_add(34)?)
        && blk.iter().any(|&b| b != 0)
    {
        let tag = *blk.first()?;
        let features = c_le_u64(blk, 1)?;
        let hosttype = c_le_u32(blk, 9)?;
        let globalseq = c_le_u32(blk, 13)?;
        let connectseq = c_le_u32(blk, 17)?;
        let nodeid = c_le_u64(blk, 21)?;
        let nodetype = *blk.get(29)?;
        let nonce = c_le_u32(blk, 30)?;
        push_if(&mut t, "tag", tag, 0);
        push_hex(&mut t, "features", features, 0, 16);
        push_if(&mut t, "hosttype", hosttype, 0);
        push_if(&mut t, "globalseq", globalseq, 0);
        push_if(&mut t, "connectseq", connectseq, 0);
        push_if(&mut t, "nodeid", nodeid, 0);
        push_if(&mut t, "nodetype", nodetype, 1);
        push_if(&mut t, "nonce", nonce, 0);
        end = addr_end.checked_add(34)?;
    }

    Some(sd(
        Protocol::Ceph,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
