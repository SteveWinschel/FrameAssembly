//! SOCKS Version 4 / 4a and Version 5 Proxy Protocol (`socks`, RFC 1928 / RFC 1929) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for SOCKS4, SOCKS4a, and SOCKS5 proxy
//! handshakes, RFC 1929 username/password subnegotiations, and `CONNECT` / `BIND` /
//! `UDP ASSOCIATE` command requests and replies carried over TCP, SCTP, DCCP, or UDP-Lite port
//! `1080`. It validates SOCKS4/4a NUL-delimited user and domain fields, SOCKS5 address-type framing
//! (`IPv4`, domain name length, `IPv6`), elides default endpoints and statuses, and preserves any
//! trailing bytes cleanly in `residual_payload`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use core::net::Ipv4Addr;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, ipv4_at, ipv6_at, sd_tp};

use super::{checked_be_u16, is_valid_raw_string_body, push_str_mod};

/// Returns `true` when `(src_port, dst_port)` identifies a SOCKS5 proxy server endpoint.
fn is_socks_server_src(src_port: u16, dst_port: u16) -> bool {
    (src_port == 1080 && dst_port != 1080) || (src_port < 1024 && dst_port >= 1024)
}

/// Decodes a SOCKS5 `ATYP` + address + 16-bit port starting at `offset`, returning `(addr, port, end)`.
fn decode_socks_endpoint(payload: &[u8], offset: usize) -> Option<(String, u16, usize)> {
    let atyp = *payload.get(offset)?;
    let (addr, port_off) = match atyp {
        0x01 => {
            let end = offset.checked_add(5)?;
            if end > payload.len() {
                return None;
            }
            (ipv4_at(payload, offset + 1).to_string(), end)
        }
        0x03 => {
            let dlen = usize::from(*payload.get(offset + 1)?);
            let start = offset.checked_add(2)?;
            let end = start.checked_add(dlen)?;
            let dom_bytes = payload.get(start..end)?;
            let dom = core::str::from_utf8(dom_bytes).ok()?;
            if !is_valid_raw_string_body(dom) {
                return None;
            }
            (dom.to_string(), end)
        }
        0x04 => {
            let end = offset.checked_add(17)?;
            if end > payload.len() {
                return None;
            }
            (ipv6_at(payload, offset + 1).to_string(), end)
        }
        _ => return None,
    };
    let port = checked_be_u16(payload, port_off)?;
    let pdu_end = port_off.checked_add(2)?;
    Some((addr, port, pdu_end))
}

/// Dissects a SOCKS4, SOCKS4a, or SOCKS5 (`socks`, TCP/universal port `1080`) PDU.
pub(crate) fn dissect_socks(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || (src_port != 1080 && dst_port != 1080)
        || payload.len() < 2
    {
        return None;
    }

    let explicit_tp = transport.is_universal_carrier().then_some(transport);
    let server_src = is_socks_server_src(src_port, dst_port);
    let ver = payload[0];

    // 1. SOCKS4/4a Server Reply (VN=0x00, CD in 90..=93, 8 bytes fixed header)
    if ver == 0x00 && payload.len() >= 8 && matches!(payload[1], 90..=93) {
        let cd = payload[1];
        let port = checked_be_u16(payload, 2)?;
        let ip = ipv4_at(payload, 4);
        let mut tokens = String::from("socks version 4 reply");
        if cd != 90 {
            let _ = write!(tokens, " status {cd}");
        }
        if ip != Ipv4Addr::UNSPECIFIED {
            push_str_mod(&mut tokens, "addr", &ip.to_string());
        }
        if port != 0 {
            let _ = write!(tokens, " targetport {port}");
        }
        let residual = payload.get(8..)?.to_vec();
        return Some(sd_tp(Protocol::Socks, tokens, residual, explicit_tp));
    }

    // 2. RFC 1929 Username/Password subnegotiation (VER = 0x01)
    if ver == 0x01 {
        if payload.len() == 2 && server_src {
            let status = payload[1];
            let mut tokens = String::from("socks version 1 reply");
            if status != 0 {
                let _ = write!(tokens, " status {status}");
            }
            return Some(sd_tp(Protocol::Socks, tokens, Vec::new(), explicit_tp));
        }
        let ulen = usize::from(*payload.get(1)?);
        let u_end = 2usize.checked_add(ulen)?;
        let user = core::str::from_utf8(payload.get(2..u_end)?).ok()?;
        let plen = usize::from(*payload.get(u_end)?);
        let p_start = u_end.checked_add(1)?;
        let p_end = p_start.checked_add(plen)?;
        let pass = core::str::from_utf8(payload.get(p_start..p_end)?).ok()?;
        if !is_valid_raw_string_body(user) || !is_valid_raw_string_body(pass) {
            return None;
        }
        let mut tokens = String::from("socks");
        if user != "user" || pass.is_empty() {
            push_str_mod(&mut tokens, "user", user);
        }
        if !pass.is_empty() {
            push_str_mod(&mut tokens, "password", pass);
        }
        let residual = payload.get(p_end..)?.to_vec();
        return Some(sd_tp(Protocol::Socks, tokens, residual, explicit_tp));
    }

    // 3. SOCKS4/4a Client Request (VN=0x04, CD in {1, 2}, DSTPORT u16, DSTIP 4B, USER\0, [DOMAIN\0])
    if ver == 0x04 && payload.len() >= 9 && matches!(payload[1], 1 | 2) {
        let cd = payload[1];
        let port = checked_be_u16(payload, 2)?;
        let ip_bytes = [payload[4], payload[5], payload[6], payload[7]];
        let user_rel_end = payload.get(8..)?.iter().position(|&b| b == 0)?;
        let user_end = 8usize.checked_add(user_rel_end)?;
        let user = core::str::from_utf8(payload.get(8..user_end)?).ok()?;
        if !is_valid_raw_string_body(user) {
            return None;
        }
        let mut pdu_end = user_end.checked_add(1)?;
        let is_socks4a =
            ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0;
        let addr_str = if is_socks4a {
            let dom_rel_end = payload.get(pdu_end..)?.iter().position(|&b| b == 0)?;
            let dom_end = pdu_end.checked_add(dom_rel_end)?;
            let dom = core::str::from_utf8(payload.get(pdu_end..dom_end)?).ok()?;
            if dom.is_empty() || !is_valid_raw_string_body(dom) {
                return None;
            }
            pdu_end = dom_end.checked_add(1)?;
            dom.to_string()
        } else {
            Ipv4Addr::from(ip_bytes).to_string()
        };

        let mut tokens = String::from("socks version 4");
        tokens.push_str(if cd == 2 { " bind" } else { " connect" });
        if addr_str != "93.184.216.34" {
            push_str_mod(&mut tokens, "addr", &addr_str);
        }
        if port != 80 {
            let _ = write!(tokens, " targetport {port}");
        }
        if !user.is_empty() {
            push_str_mod(&mut tokens, "user", user);
        }
        let residual = payload.get(pdu_end..)?.to_vec();
        return Some(sd_tp(Protocol::Socks, tokens, residual, explicit_tp));
    }

    if ver != 0x05 {
        return None;
    }

    // 4. SOCKS5 Command Request / Reply (VER=5, CMD/REP, RSV=0, ATYP in {1,3,4})
    if payload.len() >= 7
        && payload[2] == 0x00
        && matches!(payload[3], 0x01 | 0x03 | 0x04)
        && let Some((addr, port, pdu_end)) = decode_socks_endpoint(payload, 3)
    {
        let code = payload[1];
        let mut tokens = String::from("socks");
        if server_src || code == 0 || code > 3 {
            tokens.push_str(" reply");
            if code != 0 {
                let _ = write!(tokens, " status {code}");
            }
            if addr != "0.0.0.0" {
                push_str_mod(&mut tokens, "addr", &addr);
            }
            if port != 0 {
                let _ = write!(tokens, " targetport {port}");
            }
        } else {
            let cmd_kw = match code {
                1 => "connect",
                2 => "bind",
                3 => "udpassociate",
                _ => return None,
            };
            let _ = write!(tokens, " {cmd_kw}");
            if addr != "93.184.216.34" {
                push_str_mod(&mut tokens, "addr", &addr);
            }
            if port != 80 {
                let _ = write!(tokens, " targetport {port}");
            }
        }
        let residual = payload.get(pdu_end..)?.to_vec();
        return Some(sd_tp(Protocol::Socks, tokens, residual, explicit_tp));
    }

    // 5. Server Method Selection Reply (2 bytes: [0x05, method])
    if payload.len() == 2 {
        let m = payload[1];
        let mut tokens = String::from("socks");
        if server_src {
            if m != 0 {
                let _ = write!(tokens, " method {m}");
            }
        } else {
            let _ = write!(tokens, " reply method {m}");
        }
        return Some(sd_tp(Protocol::Socks, tokens, Vec::new(), explicit_tp));
    }

    // 6. Client Method Selection Greeting ([0x05, nmethods, methods...])
    let nmethods = usize::from(payload[1]);
    let end = 2usize.checked_add(nmethods)?;
    if nmethods == 0 || end > payload.len() {
        return None;
    }
    let methods = payload.get(2..end)?;
    let mut tokens = String::from("socks");
    if server_src {
        tokens.push_str(" greeting");
    }
    if !(methods.len() == 1 && methods[0] == 0x00) {
        if methods.len() == 1 {
            let _ = write!(tokens, " method {}", methods[0]);
        } else {
            let mut list = String::new();
            for (idx, m) in methods.iter().enumerate() {
                if idx > 0 {
                    list.push(',');
                }
                let _ = write!(list, "{m}");
            }
            let _ = write!(tokens, " method \"{list}\"");
        }
    }
    let residual = payload.get(end..)?.to_vec();
    Some(sd_tp(Protocol::Socks, tokens, residual, explicit_tp))
}

#[cfg(test)]
/// Unit tests verifying SOCKS4 and SOCKS4a wire synthesis and reverse roundtrip parity.
mod tests {
    use crate::backend::compile_program;
    use crate::parser::parse_program;
    use crate::pcap::serialize_pcapng;
    use crate::reverse::reverse_pcap_bytes;

    /// Verifies compile -> PCAPNG -> reverse -> recompile byte parity for SOCKS4 and SOCKS4a.
    #[test]
    fn test_socks4_and_socks4a_roundtrip() {
        let src = r#"
host c { ip 10.0.0.1 }
host s { ip 10.0.0.2 }
compile {
    c -> s socks version 4 user "alice"
    c <- s socks version 4 reply status 91 addr 198.51.100.2 targetport 8080
    c -> s socks version 4 bind addr "example.com" targetport 443 user "bob"
    c <- s socks version 4 reply
}
"#;
        let prog = match parse_program(src) {
            Ok(p) => p,
            Err(e) => panic!("parse failed: {e:?}"),
        };
        let frames = match compile_program(&prog) {
            Ok(f) => f,
            Err(e) => panic!("compile failed: {e}"),
        };
        assert_eq!(frames.len(), 4);
        let pcapng = match serialize_pcapng(&frames) {
            Ok(b) => b,
            Err(e) => panic!("pcapng failed: {e}"),
        };
        let reversed = match reverse_pcap_bytes(&pcapng) {
            Ok(output) => output,
            Err(err) => panic!("reverse failed: {err:?}"),
        };
        assert!(
            !reversed.frasm.contains("// ["),
            "fallback in:\n{}",
            reversed.frasm
        );
        let reparsed_program = match parse_program(&reversed.frasm) {
            Ok(program) => program,
            Err(err) => panic!("reparse: {err:?}\n{}", reversed.frasm),
        };
        let recompiled_frames = match compile_program(&reparsed_program) {
            Ok(frames) => frames,
            Err(err) => panic!("recompile: {err}"),
        };
        for (idx, ((expected, _), (actual, _))) in
            frames.iter().zip(recompiled_frames.iter()).enumerate()
        {
            assert_eq!(
                expected, actual,
                "frame {idx} mismatch\nreversed:\n{}",
                reversed.frasm
            );
        }
    }
}
