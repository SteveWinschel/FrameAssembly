//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) reverse decompiler.
//!
//! Standard: NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::nxp802154sniffer::DEFAULT_WPAN;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `nxp802154sniffer` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nxp802154sniffer(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let timestamp = c_be_u32(payload, 0)?;
    let id_region = payload.get(4..)?;
    let nul_off = id_region.iter().take(33).position(|&b| b == 0)?;
    if nul_off == 0 {
        return None;
    }
    let snifferid = is_printable_ascii_str(id_region.get(..nul_off)?)?;
    let meta_off = 4usize.checked_add(nul_off)?.checked_add(1)?;
    let channel = *payload.get(meta_off)?;
    let lqi = *payload.get(meta_off.checked_add(1)?)?;
    let wpan_len = usize::from(*payload.get(meta_off.checked_add(2)?)?);
    if wpan_len > 127 {
        return None;
    }
    let wpan_start = meta_off.checked_add(3)?;
    let wpan_end = wpan_start.checked_add(wpan_len)?;
    let wpan = payload.get(wpan_start..wpan_end)?;
    let mut t = String::from("nxp802154sniffer");
    push_if(&mut t, "timestamp", timestamp, 1);
    push_str_if(&mut t, "snifferid", snifferid, "SNF");
    push_if(&mut t, "channel", channel, 11);
    push_if(&mut t, "lqi", lqi, 100);
    push_bytes_if(&mut t, "wpanbytes", wpan, &DEFAULT_WPAN);
    Some(sd(
        Protocol::Nxp802154sniffer,
        t,
        payload.get(wpan_end..)?.to_vec(),
    ))
}
