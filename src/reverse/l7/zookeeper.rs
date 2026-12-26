//! Apache ZooKeeper Jute Protocol (`zookeeper`) reverse decompiler.
//!
//! Standard: Apache ZooKeeper Jute Spec (<https://zookeeper.apache.org/doc/current/zookeeperInternals.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default 16-byte zero password preserved in `DEFAULT_BODY`.
const DEFAULT_PASSWD: &[u8] = &[0u8; 16];

/// Attempts to dissect a `zookeeper` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zookeeper(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::zookeeper::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Zookeeper,
            tokens: String::from("zookeeper"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 12 {
        return None;
    }
    let pktlen = c_be_u32(payload, 0)?;
    let inner = payload.get(4..)?;
    let default_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
    let mut tokens = String::from("zookeeper");
    push_if(&mut tokens, "pktlen", pktlen, default_len);

    // Check ConnectRequest layout first: protover(4)+lastzxid(8)+timeout(4)+sessionid(8)+pwlen(4)+pw+watch(1)
    if inner.len() >= 29
        && let Some(pw_len) = c_be_u32(inner, 24).and_then(|n| usize::try_from(n).ok())
        && 28usize.checked_add(pw_len).and_then(|x| x.checked_add(1)) == Some(inner.len())
        && inner.last().is_some_and(|&w| w <= 1)
    {
        let protover = i32::from_be_bytes(inner.get(0..4)?.try_into().ok()?);
        let lastzxid = c_be_u64(inner, 4)? as i64;
        let timeout = i32::from_be_bytes(inner.get(12..16)?.try_into().ok()?);
        let sessionid = c_be_u64(inner, 16)? as i64;
        let data = inner.get(28..28usize.checked_add(pw_len)?)?;
        let watch = *inner.last()? != 0;
        if (0..=10).contains(&protover) && timeout >= 0 {
            push_if(&mut tokens, "protover", protover, 0);
            push_if(&mut tokens, "lastzxid", lastzxid, 0);
            push_if(&mut tokens, "timeout", timeout, 30_000);
            push_if(&mut tokens, "sessionid", sessionid, 0);
            push_bool_if(&mut tokens, "watch", watch, false);
            push_bytes_if(&mut tokens, "data", data, DEFAULT_PASSWD);
            return Some(ProtocolDissection {
                protocol: Protocol::Zookeeper,
                tokens,
                residual_payload: Vec::new(),
                explicit_transport: None,
            });
        }
    }

    // RequestHeader layout: xid(4)+opcode(4)+optional jute path/watch/data
    let xid = i32::from_be_bytes(inner.get(0..4)?.try_into().ok()?);
    let opcode = i32::from_be_bytes(inner.get(4..8)?.try_into().ok()?);
    if !(-2..=105).contains(&opcode) {
        return None;
    }
    let _ = write!(tokens, " xid {xid} opcode {opcode}");
    let mut pos = 8usize;
    if let Some(plen) = c_be_u32(inner, pos).and_then(|n| usize::try_from(n).ok())
        && plen > 0
        && let Some(pb) = inner.get(pos + 4..pos.checked_add(4)?.checked_add(plen)?)
        && pb.first() == Some(&b'/')
        && let Ok(path) = core::str::from_utf8(pb)
    {
        push_str_if(&mut tokens, "path", path, "");
        pos = pos.checked_add(4)?.checked_add(plen)?;
    }
    let rest = inner.get(pos..)?;
    if rest.len() == 1
        && let Some(&w) = rest.first()
        && w <= 1
    {
        push_bool_if(&mut tokens, "watch", w != 0, false);
    } else if !rest.is_empty() {
        push_bytes_if(&mut tokens, "data", rest, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Zookeeper,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
