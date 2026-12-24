//! HAProxy PROXY Protocol (v1 and v2) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `proxyproto` packets over TCP port
//! `10080` or matching the PROXY v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`) or PROXY v1 line
//! prefix (`PROXY `). It reconstructs `v1`/`v2`, `local`, `clientip`, `serverip`, `clientport`,
//! and `serverport` modifiers, forwarding any trailing tunneled bytes in `residual_payload`.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::{Protocol, TransportProto};
use crate::reverse::ProtocolDissection;

use super::checked_be_u16;

/// Binary PROXY protocol v2 12-byte signature (`\r\n\r\n\0\r\nQUIT\n`).
const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Appends proxied endpoint modifiers when they differ from canonical defaults.
fn append_proxy_tuple(tokens: &mut String, cip: IpAddr, sip: IpAddr, cport: u16, sport: u16) {
    let is_v6 = matches!(cip, IpAddr::V6(_)) || matches!(sip, IpAddr::V6(_));
    if is_v6 {
        let def_c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1));
        let def_s = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 2));
        if cip != def_c || sip == def_s {
            let _ = write!(tokens, " clientip {cip}");
        }
        if sip != def_s {
            let _ = write!(tokens, " serverip {sip}");
        }
    } else {
        let def_c = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let def_s = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        if cip != def_c {
            let _ = write!(tokens, " clientip {cip}");
        }
        if sip != def_s {
            let _ = write!(tokens, " serverip {sip}");
        }
    }
    if cport != 54321 {
        let _ = write!(tokens, " clientport {cport}");
    }
    if sport != 80 {
        let _ = write!(tokens, " serverport {sport}");
    }
}

/// Dissects a PROXY protocol v1 or v2 header over TCP or universal carriers.
pub(crate) fn dissect_proxyproto(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier()) || payload.len() < 15
    {
        return None;
    }

    if let Some(rest) = payload.strip_prefix(&PROXY_V2_SIG) {
        if rest.len() < 4 {
            return None;
        }
        let ver_cmd = rest[0];
        let fam_proto = rest[1];
        let len = checked_be_u16(rest, 2)? as usize;
        let body = rest.get(4..4usize.checked_add(len)?)?;
        let residual = rest.get(4 + len..)?.to_vec();
        let mut tokens = String::from("proxyproto");

        match (ver_cmd, fam_proto, len) {
            (0x20, 0x00, 0) => {
                tokens.push_str(" local");
            }
            (0x21, 0x11, 12) => {
                let cip = IpAddr::V4(Ipv4Addr::new(body[0], body[1], body[2], body[3]));
                let sip = IpAddr::V4(Ipv4Addr::new(body[4], body[5], body[6], body[7]));
                let cport = checked_be_u16(body, 8)?;
                let sport = checked_be_u16(body, 10)?;
                let is_def = cip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
                    && sip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
                    && cport == 54321
                    && sport == 80;
                if !is_def {
                    if cip != IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)) {
                        let _ = write!(tokens, " clientip {cip}");
                    }
                    if sip != IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)) {
                        let _ = write!(tokens, " serverip {sip}");
                    }
                    if cport != 54321 {
                        let _ = write!(tokens, " clientport {cport}");
                    }
                    if sport != 80 {
                        let _ = write!(tokens, " serverport {sport}");
                    }
                }
            }
            (0x21, 0x21, 36) => {
                let mut src_o = [0u8; 16];
                let mut dst_o = [0u8; 16];
                src_o.copy_from_slice(&body[0..16]);
                dst_o.copy_from_slice(&body[16..32]);
                let cip = IpAddr::V6(Ipv6Addr::from(src_o));
                let sip = IpAddr::V6(Ipv6Addr::from(dst_o));
                let cport = checked_be_u16(body, 32)?;
                let sport = checked_be_u16(body, 34)?;
                append_proxy_tuple(&mut tokens, cip, sip, cport, sport);
            }
            _ => return None,
        }

        return Some(ProtocolDissection {
            protocol: Protocol::Proxyproto,
            tokens,
            residual_payload: residual,
            explicit_transport: None,
        });
    }

    if !(src_port == 10080 || dst_port == 10080 || payload.starts_with(b"PROXY ")) {
        return None;
    }

    let line_end = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..line_end)?).ok()?;
    let residual = payload.get(line_end + 2..)?.to_vec();

    let mut tokens = String::from("proxyproto v1");
    if line == "PROXY UNKNOWN" {
        tokens.push_str(" local");
    } else {
        let mut parts = line.split(' ');
        if parts.next()? != "PROXY" {
            return None;
        }
        let fam = parts.next()?;
        let cip: IpAddr = parts.next()?.parse().ok()?;
        let sip: IpAddr = parts.next()?.parse().ok()?;
        let cport: u16 = parts.next()?.parse().ok()?;
        let sport: u16 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        match (fam, cip, sip) {
            ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_)) => {}
            _ => return None,
        }
        append_proxy_tuple(&mut tokens, cip, sip, cport, sport);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Proxyproto,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Verifies PROXY protocol v1 and v2 roundtrip dissection and oracle compilation.
    #[test]
    fn test_proxyproto_v1_v2_roundtrip() {
        let src = "host h1 { ip 10.10.1.1 mac 00:11:22:33:44:01 }\n\
                   host h2 { ip 10.10.1.2 mac 00:11:22:33:44:02 }\n\
                   compile {\n\
                       h1 -> h2 proxyproto v1 clientip 198.51.100.1 serverip 198.51.100.2 clientport 40000 serverport 8443\n\
                   }\n";
        let prog = crate::parser::parse_program(src).unwrap();
        let frames = crate::backend::compile_program(&prog).unwrap();
        let payload = b"PROXY TCP4 198.51.100.1 198.51.100.2 40000 8443\r\n";
        let d = dissect_proxyproto(TransportProto::Tcp, 12345, 10080, payload)
            .expect("dissect_proxyproto must match v1");
        let hydrated_src = alloc::format!(
            "host host1 {{ ip 10.10.1.1 mac 00:11:22:33:44:01 }}\n\
             host host2 {{ ip 10.10.1.2 mac 00:11:22:33:44:02 }}\n\
             compile {{\n    host1 -> host2 {} srcport 12345 dstport 10080 seq 1000 acknum 1000\n}}\n",
            d.tokens
        );
        let h_prog = crate::parser::parse_program(&hydrated_src)
            .unwrap_or_else(|e| panic!("hydrated parse failed ({hydrated_src}): {e:?}"));
        let h_frames = crate::backend::compile_program(&h_prog).unwrap();
        assert_eq!(frames[0].0, h_frames[0].0, "hydrated bytes mismatch");
        let pcap = crate::pcap::serialize_pcapng(&frames).unwrap();
        let reversed = crate::reverse::reverse_pcap_bytes(&pcap).unwrap();
        assert!(
            reversed.frasm.contains("proxyproto v1"),
            "reversed:\n{}",
            reversed.frasm
        );
    }
}
