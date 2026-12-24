//! STOMP 1.2 Messaging Protocol (`stomp`) reverse decompiler.
//!
//! Standard: STOMP 1.2 Specification (<https://stomp.github.io/stomp-specification-1.2.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `stomp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_stomp(payload: &[u8]) -> Option<ProtocolDissection> {
    let nul = payload.iter().position(|&b| b == 0)?;
    let frame = core::str::from_utf8(payload.get(..nul)?).ok()?;
    let (head, body) = frame.split_once("\n\n")?;
    let mut lines = head.split('\n');
    let command = lines.next()?.trim_end_matches('\r');

    let mut destination = "";
    let mut subid = "";
    let mut ackmode = "";
    let mut msgid = "";
    let mut contenttype = "";
    let mut acceptver = "";
    let mut hosthdr = "";
    let mut receipt = "";

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        let (k, v) = line.split_once(':')?;
        match k {
            "destination" => destination = v,
            "id" => subid = v,
            "ack" => ackmode = v,
            "message-id" => msgid = v,
            "content-type" => contenttype = v,
            "accept-version" => acceptver = v,
            "host" => hosthdr = v,
            "receipt" => receipt = v,
            _ => {}
        }
    }

    let mut tokens = String::from("stomp");
    push_str_if(&mut tokens, "command", command, "SEND");
    push_str_if(&mut tokens, "destination", destination, "/queue/events");
    push_str_if(&mut tokens, "subid", subid, "");
    push_str_if(&mut tokens, "ackmode", ackmode, "");
    push_str_if(&mut tokens, "msgid", msgid, "");
    push_str_if(&mut tokens, "contenttype", contenttype, "text/plain");
    push_str_if(&mut tokens, "acceptver", acceptver, "");
    push_str_if(&mut tokens, "hosthdr", hosthdr, "");
    push_str_if(&mut tokens, "receipt", receipt, "");
    push_str_if(&mut tokens, "body", body, "hello");

    Some(ProtocolDissection {
        protocol: Protocol::Stomp,
        tokens,
        residual_payload: payload.get(nul + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
