//! Android Debug Bridge Transport Protocol (`adb`) reverse decompiler.
//!
//! Standard: Android ADB Wire Protocol (TCP 5555).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Default NUL-terminated ADB `CNXN` banner payload.
const DEFAULT_DATA: &[u8] = b"host::\0";

/// Attempts to dissect an `adb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_adb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let cmd_le = c_le_u32(payload, 0)?;
    let magic = c_le_u32(payload, 20)?;
    // Strict shared-port guard against riemann and sigcomp on TCP 5555.
    if magic != (cmd_le ^ 0xFFFF_FFFF) {
        return None;
    }
    let cmd_bytes = payload.get(0..4)?;
    if !cmd_bytes.iter().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let cmd = core::str::from_utf8(cmd_bytes).ok()?;
    let arg0 = c_le_u32(payload, 4)?;
    let arg1 = c_le_u32(payload, 8)?;
    let datalen = c_le_u32(payload, 12)?;
    let datacrc = c_le_u32(payload, 16)?;
    let data_end = 24usize.checked_add(usize::try_from(datalen).ok()?)?;
    let data_slice = payload.get(24..data_end)?;

    let mut t = String::from("adb");
    push_str_if(&mut t, "cmd", cmd, "CNXN");
    push_if(&mut t, "arg0", arg0, 0x0100_0000);
    push_if(&mut t, "arg1", arg1, 4096);
    if datacrc != crate::builders::l7::adb::adb_checksum(data_slice) {
        push_if(&mut t, "datacrc", datacrc, 0);
    }
    if data_slice != DEFAULT_DATA {
        let data_str = core::str::from_utf8(data_slice).ok()?;
        push_str_if(&mut t, "data", data_str, "");
    }
    Some(sd(
        Protocol::Adb,
        t,
        payload.get(data_end..).unwrap_or(&[]).to_vec(),
    ))
}
