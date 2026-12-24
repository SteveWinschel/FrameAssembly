//! 3Com Network Jack (NJ200) (`njack`) wire payload builder.
//!
//! Standard: 3Com NJ200 (UDP `5264`/`5265`).

use crate::ast::NjackSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default 18-byte zero TLV payload (8B header + 18B = 26B `DEFAULT_BODY`).
const DEFAULT_TLVDATA: &[u8] = &[0; 18];

/// Builds an `njack` wire payload from `spec` and `payload_bytes`.
pub fn build_njack_payload(
    _ctx: &WireContext<'_>,
    spec: &NjackSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or("NJ200").as_bytes();
    let msgtype = spec.msgtype.unwrap_or(0);
    let tlvtype = spec.tlvtype.unwrap_or(0);
    let tlvdata = if let Some(d) = spec.tlvdata.as_deref() {
        d.to_vec()
    } else if let Some(dn) = spec.devname.filter(|s| !s.is_empty()) {
        dn.as_bytes().to_vec()
    } else if let Some(v) = spec.version.filter(|s| !s.is_empty()) {
        v.as_bytes().to_vec()
    } else {
        DEFAULT_TLVDATA.to_vec()
    };
    let explicit_len = spec.tlvlen.unwrap_or(0);

    let mut out = Vec::with_capacity(8 + tlvdata.len() + payload_bytes.len());
    for i in 0..5 {
        out.push(magic.get(i).copied().unwrap_or(0));
    }
    out.push(msgtype);
    out.push(tlvtype);
    let mut final_data = tlvdata;
    if spec.portidx.is_some() || spec.vlanid.is_some() || spec.flags.is_some() {
        if final_data.len() < 4 {
            final_data.resize(4, 0);
        }
        final_data[0] = spec.portidx.unwrap_or(0);
        let v = (spec.vlanid.unwrap_or(0) & 0x0FFF).to_be_bytes();
        final_data[1] = v[0];
        final_data[2] = v[1];
        final_data[3] = spec.flags.unwrap_or(0);
    }
    if final_data == DEFAULT_TLVDATA && explicit_len == 0 {
        out.push(0);
        out.extend_from_slice(&final_data);
    } else {
        let len_byte = if explicit_len != 0 {
            explicit_len
        } else {
            final_data.len().min(200) as u8
        };
        out.push(len_byte);
        out.extend_from_slice(&final_data);
    }
    out.extend_from_slice(payload_bytes);
    out
}
