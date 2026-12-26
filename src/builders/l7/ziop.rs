//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) Layer 7 wire payload builder.
//!
//! Standard: OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ZiopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ziop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x5A, 0x49, 0x4F, 0x50, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `ziop` wire payload from `spec` and `payload_bytes`.
pub fn build_ziop_payload(
    _ctx: &WireContext<'_>,
    spec: &ZiopSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZiopSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let magic = spec.magic.map(dec).unwrap_or_else(|| String::from("ZIOP"));
    let mut m4 = [0u8; 4];
    let mb = magic.as_bytes();
    let mn = mb.len().min(4);
    m4[..mn].copy_from_slice(&mb[..mn]);
    let flags = spec.flags.unwrap_or(0);
    let le = (flags & 1) != 0;
    let has_body = spec.compid.is_some() || spec.origlen.is_some() || spec.data.is_some();
    let data = spec.data.as_deref().unwrap_or(&[]);
    let msgsize = spec.msgsize.unwrap_or_else(|| {
        if has_body {
            u32::try_from(6usize.saturating_add(data.len())).unwrap_or(u32::MAX)
        } else {
            12
        }
    });

    let mut out =
        Vec::with_capacity(12 + if has_body { 6 + data.len() } else { 0 } + payload_bytes.len());
    out.extend_from_slice(&m4);
    out.push(spec.giopmaj.unwrap_or(1));
    out.push(spec.giopmin.unwrap_or(2));
    out.push(flags);
    out.push(spec.msgtype.unwrap_or(0));
    out.extend_from_slice(&if le {
        msgsize.to_le_bytes()
    } else {
        msgsize.to_be_bytes()
    });
    if has_body {
        let compid = spec.compid.unwrap_or(0);
        let origlen = spec
            .origlen
            .unwrap_or_else(|| u32::try_from(data.len()).unwrap_or(u32::MAX));
        out.extend_from_slice(&if le {
            compid.to_le_bytes()
        } else {
            compid.to_be_bytes()
        });
        out.extend_from_slice(&if le {
            origlen.to_le_bytes()
        } else {
            origlen.to_be_bytes()
        });
        out.extend_from_slice(data);
    }
    out.extend_from_slice(payload_bytes);
    out
}
