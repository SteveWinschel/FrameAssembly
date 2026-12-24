//! SAIA Ether-S-Bus (`sbus`) reverse decompiler.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-Bus (PG5/PCD).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::sbus::crc16_xmodem;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `sbus` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sbus(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 13 {
        return None;
    }
    let declared_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let version = *payload.get(4)?;
    if version > 1 || declared_len < 13 || declared_len > payload.len() {
        return None;
    }
    let crc_pos = declared_len.checked_sub(2)?;
    let wire_crc = c_be_u16(payload, crc_pos)?;
    let calc_crc = crc16_xmodem(payload.get(..crc_pos)?);
    let badcrc = if wire_crc == calc_crc {
        false
    } else if wire_crc == (calc_crc ^ 0xFFFF) {
        true
    } else {
        return None;
    };

    let proto = *payload.get(5)?;
    let seqnum = c_be_u16(payload, 6)?;
    let attr = *payload.get(8)?;

    let mut tokens = String::from("sbus");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "proto", proto, 0);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "attr", attr, 0);

    if attr == 2 {
        let nakcode = c_be_u16(payload, 9)?;
        push_if(&mut tokens, "nakcode", nakcode, 0);
    } else if crc_pos >= 14 {
        let dstaddr = *payload.get(9)?;
        let cmd = *payload.get(10)?;
        let rcount = *payload.get(11)?;
        let baseaddr = c_be_u16(payload, 12)?;
        push_if(&mut tokens, "dstaddr", dstaddr, 1);
        push_if(&mut tokens, "cmd", cmd, 2);
        push_if(&mut tokens, "rcount", rcount, 7);
        push_if(&mut tokens, "baseaddr", baseaddr, 0);
        if crc_pos >= 21 {
            let cmdext = *payload.get(14)?;
            let wcount = *payload.get(15)?;
            let blocktype = *payload.get(16)?;
            let blocknr = c_be_u16(payload, 17)?;
            let nakcode = c_be_u16(payload, 19)?;
            push_if(&mut tokens, "cmdext", cmdext, 0);
            push_if(&mut tokens, "wcount", wcount, 0);
            push_if(&mut tokens, "blocktype", blocktype, 0);
            push_if(&mut tokens, "blocknr", blocknr, 0);
            push_if(&mut tokens, "nakcode", nakcode, 0);
        }
    } else {
        return None;
    }

    push_bool_if(&mut tokens, "badcrc", badcrc, false);
    let residual = payload.get(declared_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Sbus, tokens, residual))
}
