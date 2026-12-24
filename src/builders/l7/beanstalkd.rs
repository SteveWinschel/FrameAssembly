//! Beanstalkd Work Queue Protocol (`beanstalkd`) Layer 7 wire payload builder.
//!
//! Standard: Beanstalkd Protocol Spec (<https://raw.githubusercontent.com/beanstalkd/beanstalkd/master/doc/protocol.txt>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::BeanstalkdSpec;
use crate::builders::WireContext;

/// Builds a `beanstalkd` wire payload from `spec` and `payload_bytes`.
pub fn build_beanstalkd_payload(
    _ctx: &WireContext<'_>,
    spec: &BeanstalkdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut s = String::new();
    if let Some(status) = spec.status
        && !status.is_empty()
    {
        match status {
            "INSERTED" => {
                let _ = write!(s, "INSERTED {}\r\n", spec.jobid.unwrap_or(1));
            }
            "RESERVED" | "OK" => {
                let body = spec.body.unwrap_or("hello");
                let _ = write!(
                    s,
                    "{status} {} {}\r\n{body}\r\n",
                    spec.jobid.unwrap_or(1),
                    body.len()
                );
            }
            _ => {
                let _ = write!(s, "{status}\r\n");
            }
        }
    } else {
        let cmd = spec.command.unwrap_or("put");
        match cmd {
            "put" => {
                let pri = spec.priority.unwrap_or(0);
                let delay = spec.delay.unwrap_or(0);
                let ttr = spec.ttr.unwrap_or(60);
                let body = spec.body.unwrap_or("hello");
                let _ = write!(s, "put {pri} {delay} {ttr} {}\r\n{body}\r\n", body.len());
            }
            "use" | "watch" | "ignore" => {
                let _ = write!(s, "{cmd} {}\r\n", spec.tube.unwrap_or("default"));
            }
            "delete" | "bury" | "touch" | "peek" => {
                let _ = write!(s, "{cmd} {}\r\n", spec.jobid.unwrap_or(1));
            }
            "release" => {
                let _ = write!(
                    s,
                    "release {} {} {}\r\n",
                    spec.jobid.unwrap_or(1),
                    spec.priority.unwrap_or(0),
                    spec.delay.unwrap_or(0)
                );
            }
            _ => {
                let _ = write!(s, "{cmd}\r\n");
            }
        }
    }
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
