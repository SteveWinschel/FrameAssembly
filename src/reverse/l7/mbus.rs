//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) reverse decompiler.
//!
//! Standard: EN 13757-2 / M-Bus Doc (<https://m-bus.com/documentation>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::mbus::mbus_checksum;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mbus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mbus(payload: &[u8]) -> Option<ProtocolDissection> {
    let b0 = *payload.first()?;
    if b0 == 0xE5 {
        return Some(sd(
            Protocol::Mbus,
            String::from("mbus frametype \"single\""),
            payload.get(1..)?.to_vec(),
        ));
    }
    if b0 == 0x10 && payload.len() >= 5 && *payload.get(4)? == 0x16 {
        let ctrl = *payload.get(1)?;
        let addr = *payload.get(2)?;
        let ck = *payload.get(3)?;
        let mut t = String::from("mbus frametype \"short\"");
        push_if(&mut t, "ctrl", ctrl, 0x08);
        push_if(&mut t, "addr", addr, 1);
        push_if(&mut t, "checksum", ck, ctrl.wrapping_add(addr));
        return Some(sd(Protocol::Mbus, t, payload.get(5..)?.to_vec()));
    }
    if b0 == 0x68 && payload.len() >= 21 {
        let l1 = *payload.get(1)?;
        let l2 = *payload.get(2)?;
        if l1 != l2 || l1 < 15 || *payload.get(3)? != 0x68 {
            return None;
        }
        let inner_end = 4usize.checked_add(usize::from(l1))?;
        let stop_idx = inner_end.checked_add(1)?;
        if *payload.get(stop_idx)? != 0x16 {
            return None;
        }
        let inner = payload.get(4..inner_end)?;
        if inner.get(13..15)? != [0x00, 0x00] {
            return None;
        }
        let ctrl = *inner.first()?;
        let addr = *inner.get(1)?;
        let ci = *inner.get(2)?;
        let ident = c_le_u32(inner, 3)?;
        let manuf = c_le_u16(inner, 7)?;
        let mbusver = *inner.get(9)?;
        let devtype = *inner.get(10)?;
        let accessno = *inner.get(11)?;
        let status = *inner.get(12)?;
        let userdata = inner.get(15..)?;
        let ck = *payload.get(inner_end)?;
        let mut t = String::from("mbus");
        push_if(&mut t, "ctrl", ctrl, 0x08);
        push_if(&mut t, "addr", addr, 1);
        push_if(&mut t, "ci", ci, 0x72);
        push_if(&mut t, "ident", ident, 0x1234_5678);
        push_if(&mut t, "manuf", manuf, 0x11A5);
        push_if(&mut t, "mbusver", mbusver, 1);
        push_if(&mut t, "devtype", devtype, 7);
        push_if(&mut t, "accessno", accessno, 1);
        push_if(&mut t, "status", status, 0);
        push_bytes_if(&mut t, "userdata", userdata, &[]);
        push_if(&mut t, "checksum", ck, mbus_checksum(inner));
        return Some(sd(
            Protocol::Mbus,
            t,
            payload.get(stop_idx.checked_add(1)?..)?.to_vec(),
        ));
    }
    None
}
