//! VB-Audio VBAN Audio-over-IP (`vban`) Layer 7 wire payload builder.
//!
//! Standard: VB-Audio VBAN Protocol Spec (<https://vb-audio.com/Services/support.htm#VBAN>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::VbanSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vban` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x56, 0x42, 0x41, 0x4E, 0x03, 0x00, 0x01, 0x01, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6D, 0x31, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default VBAN audio sample bytes (4 zero bytes).
const DEFAULT_AUDIO: &[u8] = &[0u8; 4];

/// Builds a `vban` wire payload from `spec` and `payload_bytes`.
pub fn build_vban_payload(
    _ctx: &WireContext<'_>,
    spec: &VbanSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == VbanSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_magic = spec.magic.unwrap_or("VBAN");
    let magic_dec =
        crate::parser::unescape_string(raw_magic).unwrap_or_else(|_| String::from(raw_magic));
    let mut magic = [0u8; 4];
    let mb = magic_dec.as_bytes();
    let mn = mb.len().min(4);
    magic[..mn].copy_from_slice(&mb[..mn]);

    let subproto = spec.subproto.unwrap_or(0) & 0x07;
    let srindex = spec.srindex.unwrap_or(3) & 0x1F;
    let nbsamples = spec.nbsamples.unwrap_or(0);
    let nbchannels = spec.nbchannels.unwrap_or(1);
    let datafmt = spec.datafmt.unwrap_or(1) & 0x0F;
    let codec = spec.codec.unwrap_or(0) & 0x0F;

    let raw_name = spec.streamname.unwrap_or("Stream1");
    let name_dec =
        crate::parser::unescape_string(raw_name).unwrap_or_else(|_| String::from(raw_name));
    let mut name_buf = [0u8; 16];
    let nb = name_dec.as_bytes();
    let nn = nb.len().min(16);
    name_buf[..nn].copy_from_slice(&nb[..nn]);

    let audio = spec.audiodata.as_deref().unwrap_or(DEFAULT_AUDIO);
    let mut out = Vec::with_capacity(28 + audio.len() + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.push((subproto << 5) | srindex);
    out.push(nbsamples);
    out.push(nbchannels);
    out.push((codec << 4) | datafmt);
    out.extend_from_slice(&name_buf);
    out.extend_from_slice(&spec.framecounter.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(audio);
    out.extend_from_slice(payload_bytes);
    out
}
