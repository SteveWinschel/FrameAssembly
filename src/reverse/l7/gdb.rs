//! GDB Remote Serial Protocol (`gdb`) reverse decompiler.
//!
//! Standard: GNU GDB Remote Serial Protocol (Appendix E).

use alloc::format;
use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `gdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gdb(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from baseline bsap (UDP 1234).
    let dollar = payload.iter().position(|&b| b == b'$')?;
    let ack_bytes = payload.get(..dollar)?;
    if ack_bytes.len() > 8 || !ack_bytes.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let ackchar = core::str::from_utf8(ack_bytes).ok()?;
    let rest = payload.get(dollar..)?;
    let off = dollar;
    if rest.first() != Some(&b'$') {
        return None;
    }
    let hash_rel = rest.get(1..)?.iter().position(|&b| b == b'#')?;
    let cmd_bytes = rest.get(1..1 + hash_rel)?;
    let csum_bytes = rest.get(2 + hash_rel..4 + hash_rel)?;
    if !csum_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let cmd = core::str::from_utf8(cmd_bytes).ok()?;
    let csum = core::str::from_utf8(csum_bytes).ok()?;
    let expected = format!("{:02x}", crate::builders::l7::gdb::gdb_checksum(cmd_bytes));

    let mut t = String::from("gdb");
    push_str_if(&mut t, "ackchar", ackchar, "");
    push_str_if(&mut t, "command", cmd, "g");
    if !csum.eq_ignore_ascii_case(&expected) {
        push_str_if(&mut t, "checksum", csum, "");
    }
    let end = off + 4 + hash_rel;
    Some(sd(
        Protocol::Gdb,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
