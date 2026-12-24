//! Network Block Device (NBD) (`nbd`) reverse decompiler.
//!
//! Standard: NBD Protocol Specification (IANA TCP 10809).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `nbd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nbd(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut tokens = String::from("nbd");
    let consumed: usize = if payload.starts_with(b"NBDMAGICIHAVEOPT") && payload.len() >= 18 {
        let hsflags = c_be_u16(payload, 16)?;
        push_if(&mut tokens, "hsflags", hsflags, 1);
        18
    } else if payload.starts_with(b"NBDMAGIC")
        && payload.len() >= 152
        && c_be_u64(payload, 8) == Some(0x0000_4202_8186_1253)
    {
        let offset = c_be_u64(payload, 16)?;
        let hsflags = c_be_u32(payload, 24)? as u16;
        push_str_if(&mut tokens, "mode", "oldstyle", "newstyle");
        push_if(&mut tokens, "hsflags", hsflags, 1);
        push_if(&mut tokens, "offset", offset, 0);
        152
    } else if payload.starts_with(b"IHAVEOPT") && payload.len() >= 16 {
        let optcode = c_be_u32(payload, 8)?;
        let name_len = usize::try_from(c_be_u32(payload, 12)?).ok()?;
        let name_end = 16usize.checked_add(name_len)?;
        let exportname = core::str::from_utf8(payload.get(16..name_end)?).ok()?;
        let datahex = payload.get(name_end..)?;
        push_str_if(&mut tokens, "mode", "option", "newstyle");
        push_if(&mut tokens, "optcode", optcode, 1);
        push_str_if(&mut tokens, "exportname", exportname, "");
        push_bytes_if(&mut tokens, "datahex", datahex, &[]);
        payload.len()
    } else if c_be_u32(payload, 0) == Some(0x2560_9513) && payload.len() >= 28 {
        let cmdflags = c_be_u16(payload, 4)?;
        let reqtype = c_be_u16(payload, 6)?;
        let handle = c_be_u64(payload, 8)?;
        let offset = c_be_u64(payload, 16)?;
        let datalen = c_be_u32(payload, 24)?;
        let datahex = payload.get(28..)?;
        push_str_if(&mut tokens, "mode", "request", "newstyle");
        push_if(&mut tokens, "reqtype", reqtype, 0);
        push_if(&mut tokens, "cmdflags", cmdflags, 0);
        push_if(&mut tokens, "handle", handle, 1);
        push_if(&mut tokens, "offset", offset, 0);
        if datalen != datahex.len() as u32 {
            push_if(&mut tokens, "datalen", datalen, 0);
        }
        push_bytes_if(&mut tokens, "datahex", datahex, &[]);
        payload.len()
    } else if c_be_u32(payload, 0) == Some(0x6744_6698) && payload.len() >= 16 {
        let error = c_be_u32(payload, 4)?;
        let handle = c_be_u64(payload, 8)?;
        let datahex = payload.get(16..)?;
        push_str_if(&mut tokens, "mode", "reply", "newstyle");
        push_if(&mut tokens, "error", error, 0);
        push_if(&mut tokens, "handle", handle, 1);
        push_bytes_if(&mut tokens, "datahex", datahex, &[]);
        payload.len()
    } else {
        return None;
    };

    Some(ProtocolDissection {
        protocol: Protocol::Nbd,
        tokens,
        residual_payload: payload.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}
