//! RFtap Radio Metadata Encapsulation (`rftap`) reverse decompiler.
//!
//! Standard: RFtap Protocol Specification (rftap.github.io).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default encapsulated dummy frame payload (14 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 14];
/// RFtap flag bit: DLT (`u32` LE).
const FLAG_DLT: u16 = 0x0001;
/// RFtap flag bit: actual carrier frequency (`u64` LE).
const FLAG_FREQ: u16 = 0x0002;
/// RFtap flag bit: nominal carrier frequency (`u64` LE).
const FLAG_NOMFREQ: u16 = 0x0004;
/// RFtap flag bit: carrier frequency offset (`i64` LE).
const FLAG_FREQOFS: u16 = 0x0008;
/// RFtap flag bit: signal power (`f32` LE).
const FLAG_POWER: u16 = 0x0020;
/// RFtap flag bit: noise floor (`f32` LE).
const FLAG_NOISE: u16 = 0x0040;
/// RFtap flag bit: signal-to-noise ratio (`f32` LE).
const FLAG_SNR: u16 = 0x0080;

/// Appends a finite IEEE 754 `f32` modifier token, quoting negative or exponential forms.
fn push_f32_present(out: &mut String, kw: &str, bits: u32) -> Option<()> {
    let val = f32::from_bits(bits);
    if !val.is_finite() {
        return None;
    }
    let rendered = format!("{val}");
    if rendered.starts_with('-') || rendered.contains(['e', 'E']) {
        let _ = write!(out, " {kw} \"{rendered}\"");
    } else {
        let _ = write!(out, " {kw} {rendered}");
    }
    Some(())
}

/// Attempts to dissect a `rftap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rftap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(..4) != Some(b"RFta") {
        return None;
    }
    let hdrlen = c_le_u16(payload, 4)?;
    let hdr_bytes = usize::from(hdrlen).checked_mul(4)?;
    if hdr_bytes < 8 || hdr_bytes > payload.len() {
        return None;
    }
    let flags = c_le_u16(payload, 6)?;
    let mut pos = 8usize;
    let mut tokens = String::from("rftap");
    let mut inferred = 0u16;

    if (flags & FLAG_DLT) != 0 {
        let dlt = c_le_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_DLT;
        push_if(&mut tokens, "dlt", dlt, 1);
    }
    if (flags & FLAG_FREQ) != 0 {
        let freq = c_le_u64(payload, pos)?;
        pos = pos.checked_add(8)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_FREQ;
        let _ = write!(tokens, " freq {freq}");
    }
    if (flags & FLAG_NOMFREQ) != 0 {
        let nomfreq = c_le_u64(payload, pos)?;
        pos = pos.checked_add(8)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_NOMFREQ;
        let _ = write!(tokens, " nomfreq {nomfreq}");
    }
    if (flags & FLAG_FREQOFS) != 0 {
        let freqofs = c_le_u64(payload, pos)? as i64;
        pos = pos.checked_add(8)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_FREQOFS;
        let _ = write!(tokens, " freqofs {freqofs}");
    }
    if (flags & FLAG_POWER) != 0 {
        let bits = c_le_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_POWER;
        push_f32_present(&mut tokens, "power", bits)?;
    }
    if (flags & FLAG_NOISE) != 0 {
        let bits = c_le_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_NOISE;
        push_f32_present(&mut tokens, "noise", bits)?;
    }
    if (flags & FLAG_SNR) != 0 {
        let bits = c_le_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        if pos > hdr_bytes {
            return None;
        }
        inferred |= FLAG_SNR;
        push_f32_present(&mut tokens, "snr", bits)?;
    }

    let min_words = u16::try_from(pos / 4).ok()?;
    push_if(&mut tokens, "hdrlen", hdrlen, min_words);
    if flags != inferred {
        let _ = write!(tokens, " flags {flags}");
    }

    let data = payload.get(hdr_bytes..)?;
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Rftap,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
