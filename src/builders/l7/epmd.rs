//! Erlang Port Mapper Daemon (`epmd`) wire payload builder.
//!
//! Standard: Erlang/OTP EPMD Distribution Protocol (TCP 4369).

use alloc::vec::Vec;

use crate::ast::EpmdSpec;
use crate::builders::WireContext;

/// Appends the EPMD node registration tail (`portno`..`edata`).
fn push_node_info(out: &mut Vec<u8>, spec: &EpmdSpec<'_>) {
    let portno = spec.portno.unwrap_or(0);
    let nodetype = spec.nodetype.unwrap_or(77);
    let protocol = spec.protocol.unwrap_or(0);
    let disthigh = spec.disthigh.unwrap_or(5);
    let distlow = spec.distlow.unwrap_or(5);
    let name = spec.nodename.unwrap_or("").as_bytes();
    let nlen = u16::try_from(name.len()).unwrap_or(u16::MAX);
    let edata = spec.edata.as_deref().unwrap_or(&[]);
    let elen = u16::try_from(edata.len()).unwrap_or(u16::MAX);

    out.extend_from_slice(&portno.to_be_bytes());
    out.push(nodetype);
    out.push(protocol);
    out.extend_from_slice(&disthigh.to_be_bytes());
    out.extend_from_slice(&distlow.to_be_bytes());
    out.extend_from_slice(&nlen.to_be_bytes());
    out.extend_from_slice(&name[..usize::from(nlen)]);
    out.extend_from_slice(&elen.to_be_bytes());
    out.extend_from_slice(&edata[..usize::from(elen)]);
}

/// Builds an `epmd` wire payload from `spec` and `payload_bytes`.
pub fn build_epmd_payload(
    _ctx: &WireContext<'_>,
    spec: &EpmdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(110);
    let result = spec.result.unwrap_or(0);
    let creation = spec.creation.unwrap_or(1);

    let mut msg = Vec::with_capacity(32);
    msg.push(msgtype);
    match msgtype {
        110 => {}
        120 => {
            push_node_info(&mut msg, spec);
        }
        121 => {
            msg.push(result);
            msg.extend_from_slice(&creation.to_be_bytes());
        }
        122 => {
            msg.extend_from_slice(spec.nodename.unwrap_or("").as_bytes());
        }
        111 | 119 => {
            msg.push(result);
            if result == 0 {
                push_node_info(&mut msg, spec);
            }
        }
        _ => {
            if let Some(name) = spec.nodename {
                msg.extend_from_slice(name.as_bytes());
            }
        }
    }

    let len = u16::try_from(msg.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(2 + msg.len() + payload_bytes.len());
    body.extend_from_slice(&len.to_be_bytes());
    body.extend_from_slice(&msg);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
