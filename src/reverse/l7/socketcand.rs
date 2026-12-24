//! Linux-CAN socketcand TCP Daemon (`socketcand`) reverse decompiler.
//!
//! Standard: <https://github.com/linux-can/socketcand/blob/master/doc/protocol.md>.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `socketcand` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_socketcand(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"< ") || !payload.ends_with(b" >") {
        return None;
    }
    let inner = core::str::from_utf8(payload.get(2..payload.len() - 2)?).ok()?;
    let mut parts = inner.splitn(3, ' ');
    let cmd = parts.next()?;
    let iface = parts.next().unwrap_or("");
    let args = parts.next().unwrap_or("");

    let mut tokens = String::from("socketcand");
    push_str_if(&mut tokens, "cmd", cmd, "open");
    push_str_if(&mut tokens, "iface", iface, "can0");
    push_str_if(&mut tokens, "args", args, "");

    Some(ProtocolDissection {
        protocol: Protocol::Socketcand,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
