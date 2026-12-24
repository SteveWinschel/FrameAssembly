//! RakNet / Minecraft Bedrock UDP Protocol (`raknet`) reverse decompiler.
//!
//! Standard: RakNet Offline/Connected Protocol (UDP 19132).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Default RakNet 16-byte offline message data ID magic.
const OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

/// Attempts to dissect a `raknet` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_raknet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let msgid = *payload.first()?;
    if !(0x01..=0x8f).contains(&msgid) {
        return None;
    }

    let mut tokens = String::from("raknet");
    push_hex(&mut tokens, "msgid", u64::from(msgid), 1, 2);
    let consumed: usize = match msgid {
        0x05 => {
            let magic = payload.get(1..17)?;
            if magic != OFFLINE_MAGIC {
                return None;
            }
            let protover = *payload.get(17)?;
            push_if(&mut tokens, "protover", protover, 11);
            push_if(&mut tokens, "mtusize", payload.len() as u16, 1400);
            payload.len()
        }
        0x06 => {
            if payload.len() < 28 {
                return None;
            }
            let magic = payload.get(1..17)?;
            if magic != OFFLINE_MAGIC {
                return None;
            }
            let guid = c_be_u64(payload, 17)?;
            let usesec = *payload.get(25)? != 0;
            push_if(&mut tokens, "clientguid", guid, 99);
            push_flag_if(&mut tokens, "usesec", usesec);
            let mut pos = 26usize;
            if usesec {
                push_if(&mut tokens, "cookie", c_be_u32(payload, pos)?, 0);
                pos += 4;
            }
            push_if(&mut tokens, "mtusize", c_be_u16(payload, pos)?, 1400);
            pos + 2
        }
        0x1c => {
            if payload.len() < 35 {
                return None;
            }
            let ts = c_be_u64(payload, 1)?;
            let guid = c_be_u64(payload, 9)?;
            let magic = payload.get(17..33)?;
            if magic != OFFLINE_MAGIC {
                return None;
            }
            let slen = usize::from(c_be_u16(payload, 33)?);
            let s_end = 35usize.checked_add(slen)?;
            let sid = core::str::from_utf8(payload.get(35..s_end)?).ok()?;
            push_if(&mut tokens, "timestamp", ts, 12_345_678);
            push_if(&mut tokens, "clientguid", guid, 99);
            push_str_if(&mut tokens, "serverid", sid, "");
            s_end
        }
        _ => {
            if payload.len() < 33 {
                return None;
            }
            let ts = c_be_u64(payload, 1)?;
            let magic = payload.get(9..25)?;
            let guid = c_be_u64(payload, 25)?;
            push_if(&mut tokens, "timestamp", ts, 12_345_678);
            push_bytes_if(&mut tokens, "magic", magic, &OFFLINE_MAGIC);
            push_if(&mut tokens, "clientguid", guid, 99);
            33
        }
    };

    push_bytes_if(&mut tokens, "bodyhex", payload.get(consumed..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Raknet,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
