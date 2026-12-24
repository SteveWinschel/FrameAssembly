//! Character Generator Protocol (`chargen`) reverse decompiler.
//!
//! Standard: RFC 864 Character Generator Protocol (TCP/UDP 19).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Default chargen ASCII payload string matching `DEFAULT_BODY`.
const DEFAULT_STR: &str = "!\"#$%&'()*+,-./0123456789\r\n";

/// Attempts to dissect a `chargen` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_chargen(payload: &[u8]) -> Option<ProtocolDissection> {
    let s = core::str::from_utf8(payload).ok()?;
    let mut t = String::from("chargen");
    push_str_if(&mut t, "data", s, DEFAULT_STR);
    Some(sd(Protocol::Chargen, t, alloc::vec::Vec::new()))
}
