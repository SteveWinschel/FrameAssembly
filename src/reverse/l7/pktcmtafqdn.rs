//! PacketCable MTA FQDN (`pktcmtafqdn`) reverse decompiler.
//!
//! Standard: PacketCable PKT-SP-SEC.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, format_mac_lower, push_if, push_ip_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

/// Attempts to dissect a `pktcmtafqdn` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pktcmtafqdn(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let apptag = *payload.first()?;
    if apptag != 0x6A && apptag != 0x6B {
        return None;
    }
    let mut tokens = String::from("pktcmtafqdn");
    if apptag == 0x6B {
        push_flag_if(&mut tokens, "aprep", true);
    }
    let krb_end = payload
        .get(2..)
        .and_then(|s| s.iter().position(|&b| matches!(b, 0x01..=0x06)))
        .map_or(payload.len(), |i| 2 + i);
    let krb = payload.get(1..krb_end)?;
    push_bytes_if(&mut tokens, "krbbytes", krb, &[0x00]);
    let mut pos = krb_end;
    while pos + 2 <= payload.len() {
        let tag = *payload.get(pos)?;
        let len = usize::from(*payload.get(pos + 1)?);
        let Some(val) = payload.get(pos + 2..pos + 2 + len) else {
            break;
        };
        match tag {
            0x01 => {
                let Ok(s) = core::str::from_utf8(val) else {
                    break;
                };
                push_str_if(&mut tokens, "fqdn", s, "\0");
            }
            0x02 => {
                let Ok(s) = core::str::from_utf8(val) else {
                    break;
                };
                push_str_if(&mut tokens, "realm", s, "\0");
            }
            0x03 if len == 4 => {
                if let &[a, b, c, d] = val {
                    push_ip_if(
                        &mut tokens,
                        "mtaip",
                        Ipv4Addr::new(a, b, c, d),
                        Ipv4Addr::UNSPECIFIED,
                    );
                }
            }
            0x04 if len == 6 => {
                if let &[m0, m1, m2, m3, m4, m5] = val {
                    let _ = write!(
                        tokens,
                        " mtamac {}",
                        format_mac_lower([m0, m1, m2, m3, m4, m5])
                    );
                }
            }
            0x05 if len == 4 => {
                let cid = c_be_u32(val, 0)?;
                let _ = write!(tokens, " corrid {cid}");
            }
            0x06 if len == 1 => {
                let mv = *val.first()?;
                push_if(&mut tokens, "msgver", mv, 1);
            }
            _ => break,
        }
        pos += 2 + len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Pktcmtafqdn,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
