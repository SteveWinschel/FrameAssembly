//! Nokia CIMD 2.0 SMSC Protocol (`cimd`) wire payload builder.
//!
//! Standard: Nokia CIMD 2.0.

use crate::ast::CimdSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `cimd` wire payload from `spec` and `payload_bytes`.
pub fn build_cimd_payload(
    _ctx: &WireContext<'_>,
    spec: &CimdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut opcode = 1u8;
    if spec.login {
        opcode = 1;
    }
    if spec.logout {
        opcode = 2;
    }
    if spec.submitmsg {
        opcode = 3;
    }
    if spec.delivermsg {
        opcode = 20;
    }
    if spec.alive {
        opcode = 40;
    }
    if let Some(op) = spec.opcode {
        opcode = op.min(99);
    }
    let pktnum = spec.pktnum.unwrap_or(1);

    let mut out = Vec::with_capacity(48 + payload_bytes.len());
    out.push(0x02);
    out.extend_from_slice(format!("{opcode:02}:{pktnum:03}\t").as_bytes());
    let user = spec.user.unwrap_or("user");
    let pass = spec.pass.unwrap_or("pass");
    out.extend_from_slice(format!("010:{user}\t").as_bytes());
    out.extend_from_slice(format!("011:{pass}\t").as_bytes());
    if let Some(da) = spec.destaddr {
        out.extend_from_slice(format!("021:{da}\t").as_bytes());
    }
    if let Some(oa) = spec.origaddr {
        out.extend_from_slice(format!("023:{oa}\t").as_bytes());
    }
    if let Some(tx) = spec.text {
        out.extend_from_slice(format!("033:{tx}\t").as_bytes());
    }
    if !spec.omitck {
        let ck: u8 = out.iter().copied().fold(0u8, u8::wrapping_add);
        out.extend_from_slice(format!("{ck:02X}").as_bytes());
    }
    out.push(0x03);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
