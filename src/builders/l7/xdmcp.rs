//! X Display Manager Control Protocol (XDMCP) (`xdmcp`) wire payload builder.
//!
//! Standard: X Consortium XDMCP Specification (UDP 177).

use alloc::vec::Vec;

use crate::ast::XdmcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xdmcp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00];

/// Appends an XDMCP `ARRAY8` (`u16_be len` + bytes) to `out`.
fn push_array8(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Builds an `xdmcp` wire payload from `spec` and `payload_bytes`.
pub fn build_xdmcp_payload(
    _ctx: &WireContext<'_>,
    spec: &XdmcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == XdmcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let ver = spec.xdmcpver.unwrap_or(1);
    let opcode = spec.opcode.unwrap_or(2);
    let authname = spec.authname.unwrap_or("").as_bytes();
    let authdata = spec.authdata.as_deref().unwrap_or(&[]);

    let mut body = Vec::new();
    match opcode {
        1..=4 => {
            if authname.is_empty() {
                body.push(0);
            } else {
                body.push(1);
                push_array8(&mut body, authname);
            }
        }
        5 | 6 => {
            push_array8(&mut body, authname);
            push_array8(&mut body, spec.hostname.unwrap_or("").as_bytes());
            push_array8(&mut body, spec.statusmsg.unwrap_or("").as_bytes());
        }
        7 => {
            body.extend_from_slice(&spec.displaynum.unwrap_or(0).to_be_bytes());
            push_array8(&mut body, authname);
            push_array8(&mut body, authdata);
            push_array8(
                &mut body,
                spec.mproto.unwrap_or("MIT-MAGIC-COOKIE-1").as_bytes(),
            );
            push_array8(&mut body, spec.mdata.as_deref().unwrap_or(&[]));
            push_array8(&mut body, spec.manufid.unwrap_or("").as_bytes());
        }
        8 | 10 | 13 => {
            body.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.displaynum.unwrap_or(0).to_be_bytes());
            push_array8(&mut body, spec.dispclass.unwrap_or("").as_bytes());
            push_array8(&mut body, authname);
            push_array8(&mut body, authdata);
        }
        9 | 11 | 12 => {
            body.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
            push_array8(&mut body, spec.statusmsg.unwrap_or("").as_bytes());
        }
        _ => {
            body.push(0);
        }
    }

    let mut out = Vec::with_capacity(6 + body.len() + payload_bytes.len());
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&opcode.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
