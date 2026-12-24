//! BSD Comsat / Biff Notification (`comsat`) reverse decompiler.
//!
//! Standard: BSD 4.2 comsat(8) (<https://man.openbsd.org/comsat.8>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `comsat` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_comsat(payload: &[u8]) -> Option<ProtocolDissection> {
    let nl = payload.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(..nl)?).ok()?;
    let (user, rest) = line.split_once('@')?;
    let mut t = String::from("comsat");
    push_str_if(&mut t, "user", user, "alice");
    if let Some((off_s, mbox)) = rest.split_once(':') {
        push_if(&mut t, "offset", off_s.parse::<u64>().ok()?, 0);
        push_str_if(&mut t, "mailbox", mbox, "/var/mail/alice");
    } else {
        push_if(&mut t, "offset", rest.parse::<u64>().ok()?, 0);
        push_str_if(&mut t, "mailbox", "", "/var/mail/alice");
    }
    Some(sd(
        Protocol::Comsat,
        t,
        payload.get(nl + 1..).unwrap_or(&[]).to_vec(),
    ))
}
