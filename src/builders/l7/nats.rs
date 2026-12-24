//! NATS Client Protocol (`nats`) Layer 7 wire payload builder.
//!
//! Standard: NATS Protocol Specification (<https://docs.nats.io/reference/reference-protocols/nats-protocol>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::NatsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nats` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x55, 0x42, 0x20, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x73, 0x2E, 0x6E, 0x65, 0x77, 0x20, 0x35,
    0x0D, 0x0A, 0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Computes the NATS header block length for `HPUB`/`HMSG` when `msg` starts with `NATS/1.0\r\n`.
fn nats_hdr_len(msg: &[u8]) -> usize {
    if msg.starts_with(b"NATS/1.0")
        && let Some(pos) = msg.windows(4).position(|w| w == b"\r\n\r\n")
    {
        return pos + 4;
    }
    0
}

/// Builds a `nats` wire payload from `spec` and `payload_bytes`.
pub fn build_nats_payload(
    _ctx: &WireContext<'_>,
    spec: &NatsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NatsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cmd = spec.command.map(dec).unwrap_or_else(|| String::from("PUB"));
    let subject = spec
        .subject
        .map(dec)
        .unwrap_or_else(|| String::from("orders.new"));
    let replyto = spec.replyto.map(dec).unwrap_or_default();
    let queue = spec.queue.map(dec).unwrap_or_default();
    let sid = spec.sid.map(dec).unwrap_or_else(|| String::from("1"));
    let maxmsgs = spec.maxmsgs.unwrap_or(0);
    let infojson = spec.infojson.map(dec).unwrap_or_default();
    let msgdata = spec
        .msgdata
        .map(dec)
        .unwrap_or_else(|| String::from("hello"));

    let mut line = String::with_capacity(64 + msgdata.len() + infojson.len());
    match cmd.as_str() {
        "INFO" | "CONNECT" => {
            let json = if infojson.is_empty() {
                "{}"
            } else {
                infojson.as_str()
            };
            let _ = write!(line, "{cmd} {json}\r\n");
        }
        "SUB" => {
            if queue.is_empty() {
                let _ = write!(line, "SUB {subject} {sid}\r\n");
            } else {
                let _ = write!(line, "SUB {subject} {queue} {sid}\r\n");
            }
        }
        "UNSUB" => {
            if maxmsgs == 0 {
                let _ = write!(line, "UNSUB {sid}\r\n");
            } else {
                let _ = write!(line, "UNSUB {sid} {maxmsgs}\r\n");
            }
        }
        "MSG" => {
            if replyto.is_empty() {
                let _ = write!(
                    line,
                    "MSG {subject} {sid} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            } else {
                let _ = write!(
                    line,
                    "MSG {subject} {sid} {replyto} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            }
        }
        "HMSG" => {
            let hlen = nats_hdr_len(msgdata.as_bytes());
            if replyto.is_empty() {
                let _ = write!(
                    line,
                    "HMSG {subject} {sid} {hlen} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            } else {
                let _ = write!(
                    line,
                    "HMSG {subject} {sid} {replyto} {hlen} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            }
        }
        "HPUB" => {
            let hlen = nats_hdr_len(msgdata.as_bytes());
            if replyto.is_empty() {
                let _ = write!(
                    line,
                    "HPUB {subject} {hlen} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            } else {
                let _ = write!(
                    line,
                    "HPUB {subject} {replyto} {hlen} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            }
        }
        "PING" | "PONG" => {
            let _ = write!(line, "{cmd}\r\n");
        }
        "OK" | "+OK" => {
            line.push_str("+OK\r\n");
        }
        "ERR" | "-ERR" => {
            if msgdata.starts_with('\'') && msgdata.ends_with('\'') && msgdata.len() >= 2 {
                let _ = write!(line, "-ERR {msgdata}\r\n");
            } else {
                let _ = write!(line, "-ERR '{msgdata}'\r\n");
            }
        }
        _ => {
            if replyto.is_empty() {
                let _ = write!(line, "PUB {subject} {}\r\n{msgdata}\r\n", msgdata.len());
            } else {
                let _ = write!(
                    line,
                    "PUB {subject} {replyto} {}\r\n{msgdata}\r\n",
                    msgdata.len()
                );
            }
        }
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
