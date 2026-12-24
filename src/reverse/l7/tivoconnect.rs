//! TiVoConnect Discovery Protocol (`tivoconnect`) reverse decompiler.
//!
//! Standard: TiVoConnect Automatic Machine Discovery Protocol (IANA UDP/TCP 2190).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `tivoconnect` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tivoconnect(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"tivoconnect=") {
        return None;
    }
    let text = core::str::from_utf8(payload).ok()?;
    let crlf = text.contains("\r\n");
    let mut version = 1u8;
    let mut method = "broadcast";
    let mut platform = "pc";
    let mut machine = "host";
    let mut identity = "123456";
    let mut services = "TiVoMediaServer:80/http";
    let mut swversion = "";
    let mut extra = "";

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some(v) = line.strip_prefix("tivoconnect=") {
            version = v.parse::<u8>().ok()?;
        } else if let Some(v) = line.strip_prefix("method=") {
            method = v;
        } else if let Some(v) = line.strip_prefix("platform=") {
            platform = v;
        } else if let Some(v) = line.strip_prefix("machine=") {
            machine = v;
        } else if let Some(v) = line.strip_prefix("identity=") {
            identity = v;
        } else if let Some(v) = line.strip_prefix("services=") {
            services = v;
        } else if let Some(v) = line.strip_prefix("swversion=") {
            swversion = v;
        } else if extra.is_empty() {
            extra = line;
        }
    }

    let mut tokens = String::from("tivoconnect");
    push_if(&mut tokens, "version", version, 1);
    push_str_if(&mut tokens, "method", method, "broadcast");
    push_str_if(&mut tokens, "platform", platform, "pc");
    push_str_if(&mut tokens, "machine", machine, "host");
    push_str_if(&mut tokens, "identity", identity, "123456");
    push_str_if(&mut tokens, "services", services, "TiVoMediaServer:80/http");
    push_str_if(&mut tokens, "swversion", swversion, "");
    push_bool_if(&mut tokens, "crlf", crlf, false);
    push_str_if(&mut tokens, "extra", extra, "");

    Some(ProtocolDissection {
        protocol: Protocol::Tivoconnect,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
