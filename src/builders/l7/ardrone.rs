//! Parrot AR.Drone AT Control Protocol (`ardrone`) Layer 7 wire payload builder.
//!
//! Standard: Parrot AR.Drone SDK AT Command Protocol (UDP 5556).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ArdroneSpec;
use crate::builders::WireContext;

/// Builds an `ardrone` wire payload from `spec` and `payload_bytes`.
pub fn build_ardrone_payload(
    _ctx: &WireContext<'_>,
    spec: &ArdroneSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmd = spec.command.unwrap_or("REF");
    let seq = spec.seqnum.unwrap_or(1);
    let mut line = String::new();
    if cmd == "PCMD" && spec.arg.is_none() {
        let roll = spec.roll.unwrap_or(0);
        let pitch = spec.pitch.unwrap_or(0);
        let gaz = spec.gaz.unwrap_or(0);
        let yaw = spec.yaw.unwrap_or(0);
        let _ = write!(line, "AT*PCMD={seq},1,{roll},{pitch},{gaz},{yaw}\r");
    } else if cmd == "COMWDG" && spec.arg.is_none() {
        let _ = write!(line, "AT*COMWDG={seq}\r");
    } else {
        let arg = spec.arg.unwrap_or("290717696");
        let _ = write!(line, "AT*{cmd}={seq},{arg}\r");
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
