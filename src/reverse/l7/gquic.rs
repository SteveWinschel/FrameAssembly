//! Google QUIC (gQUIC) (`gquic`) reverse decompiler.
//!
//! Standard: Google gQUIC Q039-Q046 Wire Format (legacy pre-RFC-9000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u64, c_le_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `gquic` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gquic(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from IETF QUIC long header (0xC0..=0xFF) on UDP 443.
    if payload.len() < 17 || (payload[0] & 0x80) != 0 || (payload[0] & 0x01) == 0 {
        return None;
    }
    let puflags = payload[0];
    let has_cid = (puflags & 0x08) != 0;
    let mut pos = 1usize;
    let cid = if has_cid {
        let c = c_be_u64(payload, pos)?;
        pos += 8;
        c
    } else {
        0x0102_0304_0506_0708
    };
    let ver_bytes = payload.get(pos..pos + 4)?;
    if ver_bytes[0] != b'Q'
        || ver_bytes[1] != b'0'
        || !ver_bytes[2].is_ascii_digit()
        || !ver_bytes[3].is_ascii_digit()
    {
        return None;
    }
    let version = core::str::from_utf8(ver_bytes).ok()?;
    pos += 4;
    let pktnum = c_le_u32(payload, pos)?;
    pos += 4;
    let rest = payload.get(pos..)?;

    let mut t = String::from("gquic");
    let reset = (puflags & 0x02) != 0;
    push_if(&mut t, "puflags", puflags & !0x02, 0x09);
    push_bool_if(&mut t, "reset", reset, false);
    if has_cid {
        push_if(&mut t, "cid", cid, 0x0102_0304_0506_0708);
    }
    push_str_if(&mut t, "version", version, "Q046");
    push_if(&mut t, "pktnum", pktnum, 1);

    let end = if rest == [0u8; 13].as_slice() {
        pos + 13
    } else {
        let take = rest.len().min(12);
        push_bytes_if(&mut t, "authhash", rest.get(..take)?, &[]);
        pos + take
    };
    Some(sd(
        Protocol::Gquic,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
