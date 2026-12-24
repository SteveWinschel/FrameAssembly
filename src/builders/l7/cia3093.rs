//! CiA 309-3 CANopen ASCII Gateway (`cia3093`) Layer 7 wire payload builder.
//!
//! Standard: CiA 309-3 v3.0.0 (<https://www.can-cia.org/can-knowledge/cia-309-series/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Cia3093Spec;
use crate::builders::WireContext;

/// Builds a `cia3093` wire payload from `spec` and `payload_bytes`.
pub fn build_cia3093_payload(
    _ctx: &WireContext<'_>,
    spec: &Cia3093Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let seqno = spec.seqno.unwrap_or(1);
    let mut line = String::new();
    if let Some(resp) = spec.response
        && !resp.is_empty()
    {
        let _ = write!(line, "[{seqno}] {resp}\r\n");
    } else {
        let netnum = spec.netnum.unwrap_or(0);
        let nodeid = spec.nodeid.unwrap_or(1);
        let cmd = spec.command.unwrap_or("read");
        let index = spec.index.unwrap_or(0x1000);
        let subindex = spec.subindex.unwrap_or(0);
        let dt = spec.datatype.unwrap_or("u32");
        let _ = write!(line, "[{seqno}] ");
        if netnum != 0 {
            let _ = write!(line, "{netnum} ");
        }
        match cmd {
            "read" => {
                let _ = write!(line, "{nodeid} read 0x{index:x} {subindex} {dt}\r\n");
            }
            "write" => {
                let val = spec.value.unwrap_or("0");
                let _ = write!(line, "{nodeid} write 0x{index:x} {subindex} {dt} {val}\r\n");
            }
            _ => {
                let _ = write!(line, "{nodeid} {cmd}\r\n");
            }
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
