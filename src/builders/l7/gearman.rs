//! Gearman Job Server Protocol (`gearman`) wire payload builder.
//!
//! Standard: Gearman Binary Protocol Specification (IANA TCP 4730).

use alloc::vec::Vec;

use crate::ast::GearmanSpec;
use crate::builders::WireContext;

/// Default zero-modifier `gearman` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x52, 0x45, 0x51, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x65, 0x63, 0x68, 0x6f,
];

/// Resolves the effective Gearman packet type from shortcut flags or `pkttype`.
fn resolve_pkttype(spec: &GearmanSpec<'_>) -> u32 {
    if spec.cantdo {
        2
    } else if spec.submitjob {
        7
    } else if spec.grabjob {
        9
    } else if spec.jobassign {
        11
    } else if spec.workcomplete {
        13
    } else if spec.cando {
        1
    } else {
        spec.pkttype.unwrap_or(1)
    }
}

/// Builds a `gearman` wire payload from `spec` and `payload_bytes`.
pub fn build_gearman_payload(
    _ctx: &WireContext<'_>,
    spec: &GearmanSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == GearmanSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let magic = if spec.res { b"\0RES" } else { b"\0REQ" };
    let pkttype = resolve_pkttype(spec);
    let func = spec.funcname.unwrap_or("echo");
    let worker = spec.workerid.unwrap_or("");
    let handle = spec.jobhandle.unwrap_or("");
    let unique = spec.uniqueid.unwrap_or("");
    let err = spec.errcode.unwrap_or("");

    let mut data = Vec::new();
    match pkttype {
        7 | 17 | 18 => {
            data.extend_from_slice(func.as_bytes());
            data.push(0);
            data.extend_from_slice(unique.as_bytes());
            data.push(0);
        }
        9 => {
            if spec.funcname.is_some() {
                data.extend_from_slice(func.as_bytes());
            }
        }
        11 => {
            data.extend_from_slice(handle.as_bytes());
            data.push(0);
            data.extend_from_slice(func.as_bytes());
            data.push(0);
        }
        13 => {
            data.extend_from_slice(handle.as_bytes());
            data.push(0);
        }
        19 => {
            data.extend_from_slice(err.as_bytes());
            data.push(0);
            data.extend_from_slice(func.as_bytes());
        }
        22 => {
            data.extend_from_slice(worker.as_bytes());
        }
        _ => {
            data.extend_from_slice(func.as_bytes());
        }
    }

    let header_len = spec.datalen.unwrap_or(data.len() as u32);
    let mut out = Vec::with_capacity(12 + data.len() + payload_bytes.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&pkttype.to_be_bytes());
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&data);
    out.extend_from_slice(payload_bytes);
    out
}
