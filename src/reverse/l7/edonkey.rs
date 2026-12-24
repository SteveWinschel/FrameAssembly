//! eDonkey2000 / eMule Peer-to-Peer Protocol (`edonkey`) reverse decompiler.
//!
//! Standard: eDonkey2000 / eMule Protocol (TCP 4661..4663 / UDP 4665, 4672).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if};

/// Reads a 2-byte LE length-prefixed UTF-8 string advancing `pos`.
fn read_ed_str<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = usize::from(c_le_u16(data, *pos)?);
    let start = pos.checked_add(2)?;
    let end = start.checked_add(len)?;
    let s = core::str::from_utf8(data.get(start..end)?).ok()?;
    *pos = end;
    Some(s)
}

/// Attempts to dissect an `edonkey` TCP/UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_edonkey(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let proto = *payload.first()?;
    if !matches!(proto, 0xe3 | 0xc5 | 0xd4) {
        return None;
    }
    let body_len = usize::try_from(c_le_u32(payload, 1)?).ok()?;
    if body_len < 1 {
        return None;
    }
    let end = 5usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let msgtype = *payload.get(5)?;
    let ext = payload.get(6..end)?;

    let mut tokens = String::from("edonkey");
    push_hex(&mut tokens, "edproto", u64::from(proto), 0xe3, 2);
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 1, 2);

    if ext.len() >= 2 {
        let mask = c_le_u16(ext, 0)?;
        let mut pos = 2usize;
        if (mask & 0x0001) != 0 {
            let e = pos.checked_add(16)?;
            push_bytes_if(&mut tokens, "userhash", ext.get(pos..e)?, &[]);
            pos = e;
        }
        if (mask & 0x0002) != 0 {
            push_if(&mut tokens, "clientid", c_le_u32(ext, pos)?, 0);
            pos += 4;
        }
        if (mask & 0x0004) != 0 {
            push_if(&mut tokens, "clientport", c_le_u16(ext, pos)?, 4662);
            pos += 2;
        }
        if (mask & 0x0008) != 0 {
            let e = pos.checked_add(16)?;
            push_bytes_if(&mut tokens, "filehash", ext.get(pos..e)?, &[]);
            pos = e;
        }
        if (mask & 0x0010) != 0 {
            push_str_if(&mut tokens, "nick", read_ed_str(ext, &mut pos)?, "");
        }
        if (mask & 0x0020) != 0 {
            push_str_if(&mut tokens, "query", read_ed_str(ext, &mut pos)?, "");
        }
        if (mask & 0x0040) != 0 {
            push_str_if(&mut tokens, "filename", read_ed_str(ext, &mut pos)?, "");
        }
        if (mask & 0x0080) != 0 {
            let b = ext.get(pos..pos.checked_add(4)?)?;
            push_ip_if(
                &mut tokens,
                "serverip",
                Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                Ipv4Addr::UNSPECIFIED,
            );
            pos += 4;
        }
        if (mask & 0x0100) != 0 {
            push_if(&mut tokens, "serverport", c_le_u16(ext, pos)?, 4661);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Edonkey,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
