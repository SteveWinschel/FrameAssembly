//! SliMP3 / Squeezebox Streaming Protocol (`slimp3`) wire payload builder.
//!
//! Standard: Slim Devices SliMP3 UDP Protocol (UDP 3483 / 1069).

use alloc::vec::Vec;

use crate::ast::Slimp3Spec;
use crate::builders::WireContext;

/// Default zero-modifier `slimp3` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

/// Builds a `slimp3` wire payload from `spec` and `payload_bytes`.
pub fn build_slimp3_payload(
    _ctx: &WireContext<'_>,
    spec: &Slimp3Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Slimp3Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let op = match spec.opcode {
        Some("ir") => b'i',
        Some("display") => b'l',
        Some("ack") => b'a',
        Some("stream") => b's',
        Some("discovery") => b'd',
        Some("i2c") => b'2',
        Some("data") => b'm',
        Some(_) => b'h',
        None if spec.ircode.is_some() || spec.irtime.is_some() || spec.irformat.is_some() => b'i',
        None if spec.displaytext.is_some() => b'l',
        None if spec.streamctrl.is_some() => b's',
        None if spec.dataseq.is_some() => b'm',
        None => b'h',
    };
    let mac = spec.macaddr.unwrap_or([0x02, 0, 0, 0, 0, 0x01]);
    let body = spec.bodyhex.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(24 + body.len() + payload_bytes.len());
    match op {
        b'i' => {
            out.push(b'i');
            out.push(0);
            out.extend_from_slice(&spec.irtime.unwrap_or(0).to_be_bytes());
            out.push(spec.irformat.unwrap_or(0));
            out.push(0);
            out.extend_from_slice(&spec.ircode.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&mac);
        }
        b'l' => {
            let text = spec.displaytext.unwrap_or("").as_bytes();
            out.push(b'l');
            out.extend_from_slice(&[0u8; 17]);
            out.extend_from_slice(text);
        }
        b's' => {
            out.push(b's');
            out.push(spec.streamctrl.unwrap_or(0));
            out.extend_from_slice(&[0u8; 16]);
        }
        b'm' | b'2' => {
            out.push(op);
            out.push(0);
            out.extend_from_slice(&spec.dataseq.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&[0u8; 14]);
            out.extend_from_slice(body);
        }
        _ => {
            out.push(op);
            out.push(spec.deviceid.unwrap_or(1));
            out.push(spec.revision.unwrap_or(1));
            out.extend_from_slice(&[0u8; 9]);
            out.extend_from_slice(&mac);
            out.extend_from_slice(body);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
