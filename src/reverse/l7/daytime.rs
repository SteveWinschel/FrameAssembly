//! Daytime Protocol (`daytime`) reverse decompiler.
//!
//! Standard: RFC 867 Daytime Protocol (TCP/UDP 13).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Default daytime ASCII timestamp string matching `DEFAULT_BODY`.
const DEFAULT_TIME: &str = "21 Dec 2026 12:00:00 UTC\r\n";

/// Attempts to dissect a `daytime` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_daytime(payload: &[u8]) -> Option<ProtocolDissection> {
    let s = core::str::from_utf8(payload).ok()?;
    let mut t = String::from("daytime");
    push_str_if(&mut t, "timestr", s, DEFAULT_TIME);
    Some(sd(Protocol::Daytime, t, alloc::vec::Vec::new()))
}
