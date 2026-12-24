//! SAIA Ether-S-I/O (`esio`) reverse decompiler.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-I/O.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::esio::DEFAULT_TAIL;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `esio` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_esio(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 || payload.get(0..4) != Some(b"ESIO") {
        return None;
    }
    let tlgtype = c_be_u16(payload, 4)?;
    let version = c_be_u16(payload, 6)?;
    let esiolen = c_be_u16(payload, 8)?;
    let txid = c_be_u16(payload, 10)?;
    let tlgid = c_be_u32(payload, 12)?;
    let srcstation = c_be_u32(payload, 16)?;

    let mut tokens = String::from("esio");
    push_if(&mut tokens, "tlgtype", tlgtype, 1);
    push_if(&mut tokens, "version", version, 0);

    let end = if tlgtype == 2 {
        let riostatus = *payload.get(20)?;
        let riolost = *payload.get(21)?;
        let expected_len = 14u16;
        push_if(&mut tokens, "esiolen", esiolen, expected_len);
        push_if(&mut tokens, "txid", txid, 1);
        push_if(&mut tokens, "tlgid", tlgid, 1);
        push_if(&mut tokens, "srcstation", srcstation, 1);
        push_if(&mut tokens, "riostatus", riostatus, 0);
        push_if(&mut tokens, "riolost", riolost, 0);
        24usize
    } else if payload.len() >= 32 {
        let nbrtransfers = *payload.get(20)?;
        let flags = *payload.get(21)?;
        let transferid = c_be_u32(payload, 22)?;
        let dststation = c_be_u32(payload, 26)?;
        let dlen = c_be_u16(payload, 30)?;

        let (io_slice, frame_end) = if dlen == 0 && payload.get(30..36) == Some(DEFAULT_TAIL) {
            (&[][..], 36usize)
        } else {
            let e = 32usize.checked_add(usize::from(dlen))?;
            if e > payload.len() {
                return None;
            }
            (payload.get(32..e)?, e)
        };
        let expected_len = u16::try_from(frame_end.saturating_sub(10)).ok()?;
        push_if(&mut tokens, "esiolen", esiolen, expected_len);
        push_if(&mut tokens, "txid", txid, 1);
        push_if(&mut tokens, "tlgid", tlgid, 1);
        push_if(&mut tokens, "srcstation", srcstation, 1);
        push_if(&mut tokens, "nbrtransfers", nbrtransfers, 1);
        push_if(&mut tokens, "flags", flags, 0);
        push_if(&mut tokens, "transferid", transferid, 0);
        push_if(&mut tokens, "dststation", dststation, 1);
        push_bytes_if(&mut tokens, "iodata", io_slice, &[0x00, 0x02]);
        frame_end
    } else {
        return None;
    };

    let residual = payload.get(end..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Esio, tokens, residual))
}
