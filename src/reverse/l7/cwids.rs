//! Cisco Wireless IDS Capture Protocol (`cwids`) reverse decompiler.
//!
//! Standard: Cisco WLC Wireless IDS Frame Capture (UDP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `cwids` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cwids(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 38 {
        return None;
    }
    let version = c_be_u16(payload, 0)?;
    let [b0, b1, b2, b3, b4, b5]: [u8; 6] = payload.get(2..8)?.try_into().ok()?;
    let timestamp = u64::from_be_bytes([0, 0, b0, b1, b2, b3, b4, b5]);
    let channel = *payload.get(19)?;
    if !(1..=196).contains(&channel) {
        return None;
    }
    let origlen = c_be_u16(payload, 20)?;
    let caplen = c_be_u16(payload, 22)?;
    let (wlan, residual) = if caplen >= 10 {
        let end = 28usize.checked_add(usize::from(caplen))?;
        if end > payload.len() {
            return None;
        }
        (payload.get(28..end)?, payload.get(end..).unwrap_or(&[]))
    } else {
        (payload.get(28..)?, &[][..])
    };
    let def_len = if wlan == crate::builders::l7::cwids::DEFAULT_WLANFRAME {
        0u16
    } else {
        u16::try_from(wlan.len()).unwrap_or(u16::MAX)
    };

    let mut t = String::from("cwids");
    push_if(&mut t, "version", version, 0);
    push_if(&mut t, "timestamp", timestamp, 0);
    push_if(&mut t, "channel", channel, 10);
    push_if(&mut t, "origlen", origlen, def_len);
    push_if(&mut t, "caplen", caplen, def_len);
    push_bytes_if(
        &mut t,
        "wlanframe",
        wlan,
        crate::builders::l7::cwids::DEFAULT_WLANFRAME,
    );
    Some(sd(Protocol::Cwids, t, Vec::from(residual)))
}
