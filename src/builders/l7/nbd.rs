//! Network Block Device (NBD) (`nbd`) wire payload builder.
//!
//! Standard: NBD Protocol Specification (IANA TCP 10809).

use alloc::vec::Vec;

use crate::ast::NbdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nbd` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4e, 0x42, 0x44, 0x4d, 0x41, 0x47, 0x49, 0x43, 0x49, 0x48, 0x41, 0x56, 0x45, 0x4f, 0x50, 0x54,
    0x00, 0x01,
];

/// Builds an `nbd` wire payload from `spec` and `payload_bytes`.
pub fn build_nbd_payload(
    _ctx: &WireContext<'_>,
    spec: &NbdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NbdSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mode = spec.mode.unwrap_or("newstyle");
    let hsflags = spec.hsflags.unwrap_or(1);
    let optcode = spec.optcode.unwrap_or(1);
    let reqtype = spec.reqtype.unwrap_or(0);
    let cmdflags = spec.cmdflags.unwrap_or(0);
    let handle = spec.handle.unwrap_or(1);
    let offset = spec.offset.unwrap_or(0);
    let error = spec.error.unwrap_or(0);
    let exportname = spec.exportname.unwrap_or("").as_bytes();
    let datahex = spec.datahex.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(32 + exportname.len() + datahex.len() + payload_bytes.len());
    match mode {
        "oldstyle" => {
            out.extend_from_slice(b"NBDMAGIC");
            out.extend_from_slice(&0x0000_4202_8186_1253u64.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&u32::from(hsflags).to_be_bytes());
            out.resize(152, 0);
        }
        "option" => {
            out.extend_from_slice(b"IHAVEOPT");
            out.extend_from_slice(&optcode.to_be_bytes());
            out.extend_from_slice(&(exportname.len() as u32).to_be_bytes());
            out.extend_from_slice(exportname);
            out.extend_from_slice(datahex);
        }
        "request" => {
            let datalen = spec.datalen.unwrap_or(datahex.len() as u32);
            out.extend_from_slice(&0x2560_9513u32.to_be_bytes());
            out.extend_from_slice(&cmdflags.to_be_bytes());
            out.extend_from_slice(&reqtype.to_be_bytes());
            out.extend_from_slice(&handle.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&datalen.to_be_bytes());
            out.extend_from_slice(datahex);
        }
        "reply" => {
            out.extend_from_slice(&0x6744_6698u32.to_be_bytes());
            out.extend_from_slice(&error.to_be_bytes());
            out.extend_from_slice(&handle.to_be_bytes());
            out.extend_from_slice(datahex);
        }
        _ => {
            out.extend_from_slice(b"NBDMAGIC");
            out.extend_from_slice(b"IHAVEOPT");
            out.extend_from_slice(&hsflags.to_be_bytes());
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
