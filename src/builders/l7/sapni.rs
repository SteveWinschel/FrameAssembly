//! SAP Network Interface (SAP NI) (`sapni`) wire payload builder.
//!
//! Standard: SAP Network Interface (NI) Framing Protocol.

use alloc::vec::Vec;

use crate::ast::SapniSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sapni` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x08, 0x4e, 0x49, 0x5f, 0x50, 0x49, 0x4e, 0x47, 0x00,
];

/// Builds a `sapni` wire payload from `spec` and `payload_bytes`.
pub fn build_sapni_payload(
    _ctx: &WireContext<'_>,
    spec: &SapniSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SapniSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cmd = spec.cmd.unwrap_or("ping");
    let nulterm = spec.nulterm.unwrap_or(true);
    let mut inner = Vec::with_capacity(32);

    match cmd {
        "pong" => {
            let text = match spec.msgtext {
                Some("NI_PING") | None => "NI_PONG",
                Some(other) => other,
            };
            inner.extend_from_slice(text.as_bytes());
            if nulterm {
                inner.push(0);
            }
        }
        "route" => {
            inner.extend_from_slice(b"NI_ROUTE\0");
            inner.push(spec.niversion.unwrap_or(40));
            inner.push(spec.routever.unwrap_or(2));
            inner.push(spec.entries.unwrap_or(0));
            inner.push(spec.talkmode.unwrap_or(0));
            inner.push(spec.restnodes.unwrap_or(0));
            inner.extend_from_slice(&spec.routeoffset.unwrap_or(0).to_be_bytes());
            if let Some(text) = spec.msgtext
                && text != "NI_PING"
                && !text.is_empty()
            {
                inner.extend_from_slice(text.as_bytes());
                if nulterm {
                    inner.push(0);
                }
            }
        }
        "error" => {
            inner.extend_from_slice(b"NI_RTERR\0");
            inner.extend_from_slice(&spec.errcode.unwrap_or(0).to_be_bytes());
            if let Some(text) = spec.msgtext
                && text != "NI_PING"
                && !text.is_empty()
            {
                inner.extend_from_slice(text.as_bytes());
                if nulterm {
                    inner.push(0);
                }
            }
        }
        "raw" => {
            inner.extend_from_slice(b"NI_RAW\0");
            if let Some(text) = spec.msgtext
                && text != "NI_PING"
                && !text.is_empty()
            {
                inner.extend_from_slice(text.as_bytes());
                if nulterm {
                    inner.push(0);
                }
            }
        }
        _ => {
            let text = spec.msgtext.unwrap_or("NI_PING");
            inner.extend_from_slice(text.as_bytes());
            if nulterm {
                inner.push(0);
            }
        }
    }

    if let Some(target_len) = spec.length
        && (target_len as usize) > inner.len()
        && (target_len as usize) <= 65535
    {
        inner.resize(target_len as usize, 0);
    }

    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
