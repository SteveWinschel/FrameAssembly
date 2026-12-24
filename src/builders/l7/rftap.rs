//! RFtap Radio Metadata Encapsulation (`rftap`) Layer 7 wire payload builder.
//!
//! Standard: RFtap Protocol Specification (rftap.github.io).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RftapSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rftap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x52, 0x46, 0x74, 0x61, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default encapsulated dummy frame payload (14 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 14];
/// RFtap flag bit: DLT (`u32` LE).
const FLAG_DLT: u16 = 0x0001;
/// RFtap flag bit: actual carrier frequency (`u64` LE in AST).
const FLAG_FREQ: u16 = 0x0002;
/// RFtap flag bit: nominal carrier frequency (`u64` LE in AST).
const FLAG_NOMFREQ: u16 = 0x0004;
/// RFtap flag bit: carrier frequency offset (`i64` LE in AST).
const FLAG_FREQOFS: u16 = 0x0008;
/// RFtap flag bit: signal power (`f32` LE via `f32::from_bits`).
const FLAG_POWER: u16 = 0x0020;
/// RFtap flag bit: noise floor (`f32` LE via `f32::from_bits`).
const FLAG_NOISE: u16 = 0x0040;
/// RFtap flag bit: signal-to-noise ratio (`f32` LE via `f32::from_bits`).
const FLAG_SNR: u16 = 0x0080;

/// Builds a `rftap` wire payload from `spec` and `payload_bytes`.
pub fn build_rftap_payload(
    _ctx: &WireContext<'_>,
    spec: &RftapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RftapSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_magic = spec.magic.unwrap_or("RFta");
    let magic_dec =
        crate::parser::unescape_string(raw_magic).unwrap_or_else(|_| String::from(raw_magic));
    let mut magic = [0u8; 4];
    let mb = magic_dec.as_bytes();
    let mn = mb.len().min(4);
    magic[..mn].copy_from_slice(&mb[..mn]);

    let mut flags = spec.flags.unwrap_or(FLAG_DLT);
    if spec.dlt.is_some() {
        flags |= FLAG_DLT;
    }
    if spec.freq.is_some() {
        flags |= FLAG_FREQ;
    }
    if spec.nomfreq.is_some() {
        flags |= FLAG_NOMFREQ;
    }
    if spec.freqofs.is_some() {
        flags |= FLAG_FREQOFS;
    }
    if spec.power.is_some() {
        flags |= FLAG_POWER;
    }
    if spec.noise.is_some() {
        flags |= FLAG_NOISE;
    }
    if spec.snr.is_some() {
        flags |= FLAG_SNR;
    }

    let mut fields = Vec::with_capacity(40);
    if (flags & FLAG_DLT) != 0 {
        fields.extend_from_slice(&spec.dlt.unwrap_or(1).to_le_bytes());
    }
    if (flags & FLAG_FREQ) != 0 {
        fields.extend_from_slice(&spec.freq.unwrap_or(0).to_le_bytes());
    }
    if (flags & FLAG_NOMFREQ) != 0 {
        fields.extend_from_slice(&spec.nomfreq.unwrap_or(0).to_le_bytes());
    }
    if (flags & FLAG_FREQOFS) != 0 {
        fields.extend_from_slice(&spec.freqofs.unwrap_or(0).to_le_bytes());
    }
    if (flags & FLAG_POWER) != 0 {
        fields.extend_from_slice(&f32::from_bits(spec.power.unwrap_or(0)).to_le_bytes());
    }
    if (flags & FLAG_NOISE) != 0 {
        fields.extend_from_slice(&f32::from_bits(spec.noise.unwrap_or(0)).to_le_bytes());
    }
    if (flags & FLAG_SNR) != 0 {
        fields.extend_from_slice(&f32::from_bits(spec.snr.unwrap_or(0)).to_le_bytes());
    }

    let min_words = u16::try_from((8 + fields.len()) / 4).unwrap_or(u16::MAX);
    let hdrlen = match spec.hdrlen {
        Some(h) if h >= min_words && h <= 255 => h,
        _ => min_words,
    };
    let target_hdr_bytes = usize::from(hdrlen) * 4;
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let mut out = Vec::with_capacity(target_hdr_bytes + data.len() + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&hdrlen.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&fields);
    if out.len() < target_hdr_bytes {
        out.resize(target_hdr_bytes, 0);
    }
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
