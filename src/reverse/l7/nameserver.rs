//! IEN 116 Host Name Server (`nameserver`) reverse decompiler.
//!
//! Standard: IEN 116 (<https://www.rfc-editor.org/ien/ien116.txt>).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if, sd};

/// Attempts to dissect a `nameserver` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nameserver(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let opcode = *payload.first()?;
    if !(1..=3).contains(&opcode) {
        return None;
    }
    let bytecount = *payload.get(1)?;
    let data_end = 2usize.checked_add(usize::from(bytecount))?;
    let data = payload.get(2..data_end)?;
    let entry_byte = *data.first()?;
    if !matches!(entry_byte, b'!' | b'@' | b';') {
        return None;
    }
    let default_entry = match opcode {
        2 => "@",
        3 => ";",
        _ => "!",
    };
    let entry_str = core::str::from_utf8(data.get(..1)?).ok()?;
    let mut t = String::from("nameserver");
    push_if(&mut t, "opcode", opcode, 1);
    push_str_if(&mut t, "entrytype", entry_str, default_entry);
    if opcode == 2 && data.len() == 5 && entry_byte == b'@' {
        let octets: [u8; 4] = data.get(1..5)?.try_into().ok()?;
        let ip = Ipv4Addr::from(octets);
        push_ip_if(&mut t, "hostaddr", ip, Ipv4Addr::UNSPECIFIED);
    } else {
        let host_bytes = data.get(1..)?.strip_suffix(b"\n")?;
        let hostname = is_printable_ascii_str(host_bytes)?;
        push_str_if(&mut t, "hostname", hostname, "host.local");
    }
    Some(sd(
        Protocol::Nameserver,
        t,
        payload.get(data_end..)?.to_vec(),
    ))
}
