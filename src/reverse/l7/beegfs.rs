//! BeeGFS NetMessage Protocol (`beegfs`) reverse decompiler.
//!
//! Standard: BeeGFS Open-Source NetMessage Header (<https://git.beegfs.com/pub/v7>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `beegfs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_beegfs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let msglen = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    if msglen < 16 || msglen > payload.len() {
        return None;
    }
    let msgtype = c_le_u16(payload, 4)?;
    let targetid = c_le_u16(payload, 6)?;
    let protomaj = *payload.get(8)?;
    let flags = *payload.get(9)?;
    let sequence = c_le_u32(payload, 12)?;
    if msgtype == 0 || !(1..=10).contains(&protomaj) {
        return None;
    }
    let body = payload.get(16..msglen)?;

    let mut t = String::from("beegfs");
    push_if(&mut t, "msgtype", msgtype, 1);
    push_if(&mut t, "targetid", targetid, 0);
    push_hex(&mut t, "flags", u64::from(flags), 0, 2);
    push_if(&mut t, "protomaj", protomaj, 1);
    push_if(&mut t, "sequence", sequence, 1);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Beegfs,
        t,
        payload.get(msglen..).unwrap_or(&[]).to_vec(),
    ))
}
