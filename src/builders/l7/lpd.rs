//! Line Printer Daemon Protocol (LPD/LPR) (`lpd`) wire payload builder.
//!
//! Standard: RFC 1179 (Line Printer Daemon Protocol, IANA TCP 515).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::LpdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lpd` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x02, 0x6c, 0x70, 0x0a];

/// Builds an `lpd` wire payload from `spec` and `payload_bytes`.
pub fn build_lpd_payload(
    _ctx: &WireContext<'_>,
    spec: &LpdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == LpdSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cmd = spec.cmd.unwrap_or(2);
    let queue = spec.queue.unwrap_or("lp");
    let agent = spec.agent.unwrap_or("");
    let jobnum = spec.jobnum.unwrap_or(0);
    let subcmd = spec.subcmd.unwrap_or(0);
    let count = spec.count.unwrap_or(0);
    let filename = spec.filename.unwrap_or("");
    let ctrlhost = spec.ctrlhost.unwrap_or("");
    let ctrluser = spec.ctrluser.unwrap_or("");
    let ctrltitle = spec.ctrltitle.unwrap_or("");

    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.push(cmd);
    out.extend_from_slice(queue.as_bytes());
    if !agent.is_empty() {
        out.push(b' ');
        out.extend_from_slice(agent.as_bytes());
    }
    if jobnum != 0 {
        let mut jb = alloc::string::String::new();
        let _ = write!(jb, " {jobnum}");
        out.extend_from_slice(jb.as_bytes());
    }
    out.push(b'\n');

    if subcmd != 0 || count != 0 || !filename.is_empty() {
        out.push(subcmd);
        let mut sb = alloc::string::String::new();
        let _ = writeln!(sb, "{count} {filename}");
        out.extend_from_slice(sb.as_bytes());
    }
    if !ctrlhost.is_empty() {
        out.push(b'H');
        out.extend_from_slice(ctrlhost.as_bytes());
        out.push(b'\n');
    }
    if !ctrluser.is_empty() {
        out.push(b'P');
        out.extend_from_slice(ctrluser.as_bytes());
        out.push(b'\n');
    }
    if !ctrltitle.is_empty() {
        out.push(b'T');
        out.extend_from_slice(ctrltitle.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(payload_bytes);
    out
}
