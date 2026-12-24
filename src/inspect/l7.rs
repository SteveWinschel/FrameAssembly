//! Layer 7 protocol signature detection, port disambiguation, and sanitized detail extractors.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::ports::port_to_l7_name;
use super::sanitize_display_text;

/// Returns the starting byte offset of `needle` within `haystack`, if found.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Returns `true` when `haystack` contains `needle` under ASCII case-insensitive matching.
fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Returns `true` when `payload` begins with a cleartext HTTP/1.x or HTTP/2 start line.
fn starts_with_http(payload: &[u8]) -> bool {
    if payload.starts_with(b"HTTP/1.") || payload.starts_with(b"HTTP/2") {
        return true;
    }
    let is_method = [
        b"GET ".as_slice(),
        b"POST ".as_slice(),
        b"PUT ".as_slice(),
        b"DELETE ".as_slice(),
        b"HEAD ".as_slice(),
        b"OPTIONS ".as_slice(),
        b"PATCH ".as_slice(),
        b"CONNECT ".as_slice(),
        b"TRACE ".as_slice(),
    ]
    .iter()
    .any(|m| payload.starts_with(m));
    if !is_method {
        return false;
    }
    let line_end = payload
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(payload.len());
    let first_line = &payload[..line_end];
    !first_line.starts_with(b"OPTIONS rtsp:")
        && !first_line.starts_with(b"OPTIONS sip:")
        && find_subslice(first_line, b"RTSP/").is_none()
        && find_subslice(first_line, b"SIP/").is_none()
}

/// Returns `true` when an HTTP message carries an NTLM negotiation header.
fn is_ntlm_http_payload(payload: &[u8]) -> bool {
    starts_with_http(payload)
        && (contains_ascii_ci(payload, b"authorization: ntlm")
            || contains_ascii_ci(payload, b"www-authenticate: ntlm")
            || contains_ascii_ci(payload, b"proxy-authenticate: ntlm"))
}

/// Returns `true` when an HTTP message carries an RFC 8484 DNS-over-HTTPS request or reply.
fn is_doh_http_payload(payload: &[u8]) -> bool {
    starts_with_http(payload)
        && (contains_ascii_ci(payload, b"application/dns-message")
            || (payload.starts_with(b"GET ")
                && (find_subslice(payload, b"?dns=").is_some()
                    || find_subslice(payload, b"&dns=").is_some())))
}

/// Returns `true` when an HTTP message carries an RFC 6960 OCSP request or response.
fn is_ocsp_http_payload(payload: &[u8]) -> bool {
    starts_with_http(payload)
        && (contains_ascii_ci(payload, b"application/ocsp-request")
            || contains_ascii_ci(payload, b"application/ocsp-response"))
}

/// Returns `true` when an HTTP message upgrades a connection to WebSocket.
fn is_websocket_http_upgrade(payload: &[u8]) -> bool {
    starts_with_http(payload) && contains_ascii_ci(payload, b"upgrade: websocket")
}

/// Returns `true` when `payload` matches an RFC 6455 unfragmented WebSocket frame.
fn is_websocket_frame(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let b0 = payload[0];
    let b1 = payload[1];
    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    let opcode = b0 & 0x0F;
    if !fin || rsv != 0 || !matches!(opcode, 1 | 2 | 8 | 9 | 10) {
        return false;
    }
    let masked = (b1 & 0x80) != 0;
    let mut pos = 2usize;
    let len_7 = (b1 & 0x7F) as usize;
    let body_len = match len_7 {
        0..=125 => len_7,
        126 => {
            let Some(ext) = payload.get(pos..pos + 2) else {
                return false;
            };
            pos += 2;
            u16::from_be_bytes([ext[0], ext[1]]) as usize
        }
        _ => {
            let Some(ext) = payload.get(pos..pos + 8) else {
                return false;
            };
            pos += 8;
            let len_u64 = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            let Ok(len_usize) = usize::try_from(len_u64) else {
                return false;
            };
            len_usize
        }
    };
    if masked {
        pos = pos.saturating_add(4);
    }
    pos.checked_add(body_len) == Some(payload.len())
}

/// Returns `true` when `payload` uses NETCONF XML or RFC 6242 chunked framing.
fn is_netconf_payload(payload: &[u8]) -> bool {
    if payload.starts_with(b"<?xml")
        || payload.starts_with(b"<hello")
        || payload.starts_with(b"<rpc")
        || find_subslice(payload, b"]]>]]>").is_some()
    {
        return true;
    }
    if let Some(after_prefix) = payload.strip_prefix(b"\n#") {
        let mut digits = 0usize;
        for &b in after_prefix {
            if b.is_ascii_digit() {
                digits += 1;
            } else {
                return digits > 0 && b == b'\n';
            }
        }
    }
    false
}

/// Returns `true` when `payload` matches an RFC 4253 SSH binary packet header and length.
fn is_ssh_binary_packet(payload: &[u8]) -> bool {
    let Some(&[b0, b1, b2, b3, pad_len]) = payload.first_chunk::<5>() else {
        return false;
    };
    let pkt_len = u32::from_be_bytes([b0, b1, b2, b3]) as usize;
    let pad = usize::from(pad_len);
    pkt_len >= 12 && pad >= 4 && pad < pkt_len && pkt_len.checked_add(4) == Some(payload.len())
}

/// Computes a reflected CRC-16 (`0xA001` polynomial) over `bytes` from the given seed.
fn crc16_a001(bytes: &[u8], init: u16) -> u16 {
    let mut crc = init;
    for &b in bytes {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Returns `true` when `payload` matches an Emerson ROCplus header and length/CRC check.
fn is_rocplus_payload(payload: &[u8]) -> bool {
    let len = payload.len();
    if len < 8 || payload[3] != 0 || payload[5] > 240 || 8 + usize::from(payload[5]) != len {
        return false;
    }
    if payload[0] == 0xFF && matches!(payload[1], 0xFB..=0xFE) {
        let body = &payload[..len - 2];
        let trailer_le = u16::from_le_bytes([payload[len - 2], payload[len - 1]]);
        let trailer_be = u16::from_be_bytes([payload[len - 2], payload[len - 1]]);
        let crc0 = crc16_a001(body, 0x0000);
        let crc1 = crc16_a001(body, 0xFFFF);
        return crc0 == trailer_le
            || crc0 == trailer_be
            || crc1 == trailer_le
            || crc1 == trailer_be;
    }
    true
}

/// Returns `true` when `payload` is Telnet IAC negotiation or printable ASCII NVT text.
fn is_telnet_payload(payload: &[u8]) -> bool {
    !payload.is_empty()
        && ((payload.len() >= 2 && payload[0] == 0xFF && matches!(payload[1], 0xFA..=0xFE))
            || payload
                .iter()
                .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\r' | b'\n' | b'\t')))
}

/// Disambiguates ISO-on-TCP (TPKT + COTP DT) payloads into `S7COMM`, `S7COMMPLUS`, or `MMS`.
fn detect_iso_on_tcp(payload: &[u8]) -> Option<&'static str> {
    if payload.len() >= 8 && payload[0..2] == [0x03, 0x00] && payload[4..7] == [0x02, 0xF0, 0x80] {
        match payload[7] {
            0x32 => Some("S7COMM"),
            0x72 => Some("S7COMMPLUS"),
            0x0D | 0x0E => Some("MMS"),
            _ if payload.get(7..11) == Some(&[0x01, 0x00, 0x01, 0x00]) => Some("MMS"),
            _ => None,
        }
    } else {
        None
    }
}

/// Disambiguates RFC 5766 TURN vs RFC 5389/8489 STUN messages on shared port `3478`.
pub(super) fn detect_turn_or_stun(payload: &[u8]) -> Option<&'static str> {
    if payload.len() >= 4 {
        let channel = u16::from_be_bytes([payload[0], payload[1]]);
        let data_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        let padded_len = (data_len + 3) & !3;
        if (0x4000..=0x7FFF).contains(&channel)
            && (4 + data_len == payload.len() || 4 + padded_len == payload.len())
        {
            return Some("TURN");
        }
    }
    if payload.len() >= 20 && (payload[0] & 0xC0) == 0 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
    {
        let msg_type = u16::from_be_bytes([payload[0], payload[1]]);
        let method = (msg_type & 0x000F) | ((msg_type & 0x00E0) >> 1) | ((msg_type & 0x3E00) >> 2);
        return match method {
            0x0003 | 0x0004 | 0x0006..=0x000C => Some("TURN"),
            0x0001 => Some("STUN"),
            _ => None,
        };
    }
    if payload.len() >= 68 && payload.starts_with(b"\x13BitTorrent protocol") {
        return Some("BITTORRENT");
    }

    None
}

/// Returns `true` when `payload` is a complete RFC 6347 / RFC 9147 DTLS record.
pub(super) fn is_dtls_record(payload: &[u8]) -> bool {
    payload.len() >= 13
        && matches!(payload[0], 20..=25)
        && matches!(
            payload.get(1..3),
            Some(&[0xfe, 0xfd]) | Some(&[0xfe, 0xff]) | Some(&[0xfe, 0xfc])
        )
        && 13usize.saturating_add(usize::from(u16::from_be_bytes([payload[11], payload[12]])))
            == payload.len()
}

/// Inspects a non-empty stream payload for signature-based L7 protocols and port disambiguation.
pub(super) fn detect_stream_l7(sport: u16, dport: u16, payload: &[u8]) -> Option<&'static str> {
    if payload.starts_with(b"\x0D\x0A\x0D\x0A\x00\x0D\x0AQUIT\x0A")
        || payload.starts_with(b"PROXY TCP4 ")
        || payload.starts_with(b"PROXY TCP6 ")
        || payload.starts_with(b"PROXY UNKNOWN")
    {
        return Some("PROXYPROTO");
    }
    if payload.get(4..8) == Some(b"\xFFSMB") || payload.starts_with(b"\xFFSMB") {
        return Some("SMB1");
    }
    if (sport == 139 || dport == 139) && matches!(payload.first(), Some(0x81..=0x85)) {
        return Some("NBSS");
    }
    if payload.starts_with(b"PRI * HTTP/2.0") {
        return Some("HTTP2");
    }
    if is_dtls_record(payload) {
        return Some("DTLS");
    }
    if payload.starts_with(b"ZBXD\x01") && payload.len() >= 13 {
        return Some("ZABBIX");
    }
    if payload.starts_with(b"ICAP/1.0 ")
        || payload.split(|&b| b == b'\n').next().is_some_and(|line| {
            line.strip_suffix(b"\r")
                .unwrap_or(line)
                .ends_with(b" ICAP/1.0")
        })
    {
        return Some("ICAP");
    }

    let is_http_port = matches!(sport, 80 | 443 | 8000 | 8080 | 8443)
        || matches!(dport, 80 | 443 | 8000 | 8080 | 8443);
    if is_http_port || starts_with_http(payload) {
        if is_ntlm_http_payload(payload) {
            return Some("NTLM");
        }
        if is_doh_http_payload(payload) {
            return Some("DOH");
        }
        if is_ocsp_http_payload(payload) {
            return Some("OCSP");
        }
        if is_websocket_http_upgrade(payload) {
            return Some("WEBSOCKET");
        }
        if is_http_port && is_websocket_frame(payload) {
            return Some("WEBSOCKET");
        }
        if (matches!(sport, 443 | 8443) || matches!(dport, 443 | 8443)) && starts_with_http(payload)
        {
            return Some("HTTP");
        }
    }

    if (sport == 102 || dport == 102 || (sport != 3389 && dport != 3389))
        && let Some(proto) = detect_iso_on_tcp(payload)
    {
        return Some(proto);
    }

    if sport == 830 || dport == 830 {
        if payload.starts_with(b"SSH-") {
            return Some("SSH");
        }
        if is_netconf_payload(payload) {
            return Some("NETCONF");
        }
        if is_ssh_binary_packet(payload) {
            return Some("SSH");
        }
        return Some("NETCONF");
    }

    if (sport == 3478 || dport == 3478)
        && let Some(proto) = detect_turn_or_stun(payload)
    {
        return Some(proto);
    }

    if sport == 4000 || dport == 4000 {
        if is_rocplus_payload(payload) {
            return Some("ROCPLUS");
        }
        if is_telnet_payload(payload) {
            return Some("TELNET");
        }
        return Some("ROCPLUS");
    }

    if payload.len() >= 68 && payload.starts_with(b"\x13BitTorrent protocol") {
        return Some("BITTORRENT");
    }

    None
}

/// Infers an L7 protocol label for universal L4 carriers (`sctp`, `dccp`, `udplite`).
pub(super) fn infer_universal_l7_label(
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Option<&'static str> {
    if !payload.is_empty()
        && let Some(detected) = detect_stream_l7(sport, dport, payload)
    {
        return Some(detected);
    }
    port_to_l7_name(dport, true)
        .or_else(|| port_to_l7_name(sport, true))
        .or_else(|| port_to_l7_name(dport, false))
        .or_else(|| port_to_l7_name(sport, false))
}

/// Parses an ASN.1 BER definite length starting at `*pos`, returning the content slice length.
fn read_ber_len(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *buf.get(*pos)?;
    *pos += 1;
    if (first & 0x80) == 0 {
        return Some(usize::from(first));
    }
    let octets = usize::from(first & 0x7F);
    if octets == 0 || octets > 4 || *pos + octets > buf.len() {
        return None;
    }
    let mut val = 0usize;
    for &b in &buf[*pos..*pos + octets] {
        val = (val << 8) | usize::from(b);
    }
    *pos += octets;
    Some(val)
}

/// Extracts a concise DNS question summary (`Query A example.com` / `Response A example.com`).
fn extract_dns_detail(payload: &[u8], is_tcp: bool) -> Option<String> {
    let dns = if is_tcp && payload.len() >= 14 {
        let tcp_dns_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
        if 2 + tcp_dns_len <= payload.len() {
            &payload[2..2 + tcp_dns_len]
        } else {
            payload
        }
    } else {
        payload
    };
    if dns.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let kind = if (flags & 0x8000) != 0 {
        "Response"
    } else {
        "Query"
    };
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return Some(format!("DNS {kind}"));
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    for _ in 0..64 {
        let &len = dns.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos = pos.saturating_add(2);
            break;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = usize::from(len);
        pos += 1;
        let label_bytes = dns.get(pos..pos + l)?;
        let label_str = core::str::from_utf8(label_bytes).ok()?;
        labels.push(sanitize_display_text(label_str, 63));
        pos += l;
    }
    let qname = if labels.is_empty() {
        String::from(".")
    } else {
        sanitize_display_text(&labels.join("."), 96)
    };
    let qtype_str = if let Some(&[hi, lo]) = dns.get(pos..pos + 2) {
        match u16::from_be_bytes([hi, lo]) {
            1 => " A",
            2 => " NS",
            5 => " CNAME",
            6 => " SOA",
            12 => " PTR",
            15 => " MX",
            16 => " TXT",
            28 => " AAAA",
            33 => " SRV",
            65 => " HTTPS",
            255 => " ANY",
            _ => "",
        }
    } else {
        ""
    };
    Some(format!("DNS {kind}{qtype_str} {qname}"))
}

/// Extracts a concise TLS handshake summary including `ClientHello` SNI when present.
fn extract_tls_detail(payload: &[u8]) -> Option<String> {
    if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    match payload[5] {
        0x01 => {
            if payload.len() < 44 {
                return Some(String::from("TLS ClientHello"));
            }
            let mut pos = 43usize;
            let sid_len = usize::from(*payload.get(pos)?);
            pos = pos.checked_add(1 + sid_len)?;
            let cs_bytes = payload.get(pos..pos + 2)?;
            let cs_len = usize::from(u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]));
            pos = pos.checked_add(2 + cs_len)?;
            let comp_len = usize::from(*payload.get(pos)?);
            pos = pos.checked_add(1 + comp_len)?;
            if let Some(ext_total_bytes) = payload.get(pos..pos + 2) {
                let ext_total =
                    usize::from(u16::from_be_bytes([ext_total_bytes[0], ext_total_bytes[1]]));
                pos += 2;
                let end = pos.saturating_add(ext_total).min(payload.len());
                while pos + 4 <= end {
                    let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
                    let ext_len =
                        usize::from(u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]));
                    pos += 4;
                    let Some(ext_body) = payload.get(pos..pos + ext_len) else {
                        break;
                    };
                    if ext_type == 0x0000 && ext_body.len() >= 5 && ext_body[2] == 0x00 {
                        let host_len = usize::from(u16::from_be_bytes([ext_body[3], ext_body[4]]));
                        if let Some(host_bytes) = ext_body.get(5..5 + host_len)
                            && let Ok(host_str) = core::str::from_utf8(host_bytes)
                            && !host_str.is_empty()
                        {
                            let clean = sanitize_display_text(host_str, 96);
                            return Some(format!("TLS ClientHello (SNI: {clean})"));
                        }
                    }
                    pos += ext_len;
                }
            }
            Some(String::from("TLS ClientHello"))
        }
        0x02 => Some(String::from("TLS ServerHello")),
        _ => None,
    }
}

/// Extracts a concise HTTP/1.x request method + URI + `Host` header or status-line summary.
fn extract_http_detail(payload: &[u8]) -> Option<String> {
    if !starts_with_http(payload) {
        return None;
    }
    let head = &payload[..payload.len().min(2048)];
    let line_end = head
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(head.len());
    let first_line = core::str::from_utf8(&head[..line_end]).ok()?.trim();
    if first_line.starts_with("HTTP/") {
        return Some(sanitize_display_text(first_line, 80));
    }
    let mut tokens = first_line.split_whitespace();
    let method = sanitize_display_text(tokens.next()?, 16);
    let uri = sanitize_display_text(tokens.next().unwrap_or("/"), 64);
    for raw_line in head[line_end..].split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.len() >= 5
            && line[..5].eq_ignore_ascii_case(b"host:")
            && let Ok(val) = core::str::from_utf8(&line[5..])
        {
            let host_clean = sanitize_display_text(val.trim(), 64);
            if !host_clean.is_empty() {
                return Some(format!("HTTP {method} {uri} (Host: {host_clean})"));
            }
        }
    }
    Some(format!("HTTP {method} {uri}"))
}

/// Maps an ASN.1 BER context-specific SNMP PDU tag byte (`0xA0`..`0xA8`) to its standard name.
fn snmp_pdu_tag_name(tag: u8) -> Option<&'static str> {
    match tag {
        0xA0 => Some("GetRequest"),
        0xA1 => Some("GetNextRequest"),
        0xA2 => Some("GetResponse"),
        0xA3 => Some("SetRequest"),
        0xA4 => Some("Trap"),
        0xA5 => Some("GetBulkRequest"),
        0xA6 => Some("InformRequest"),
        0xA7 => Some("SNMPv2-Trap"),
        0xA8 => Some("Report"),
        _ => None,
    }
}

/// Extracts a concise SNMP version and PDU type summary (`SNMPv2c GetRequest`, `SNMPv3 Trap`).
fn extract_snmp_detail(payload: &[u8]) -> Option<String> {
    if *payload.first()? != 0x30 {
        return None;
    }
    let mut pos = 1usize;
    let _msg_len = read_ber_len(payload, &mut pos)?;
    if *payload.get(pos)? != 0x02 {
        return None;
    }
    pos += 1;
    let ver_len = read_ber_len(payload, &mut pos)?;
    if ver_len != 1 {
        return None;
    }
    let version = *payload.get(pos)?;
    pos += 1;
    match version {
        0 | 1 => {
            let ver_str = if version == 0 { "SNMPv1" } else { "SNMPv2c" };
            if *payload.get(pos)? != 0x04 {
                return Some(String::from(ver_str));
            }
            pos += 1;
            let comm_len = read_ber_len(payload, &mut pos)?;
            pos = pos.checked_add(comm_len)?;
            if let Some(&pdu_tag) = payload.get(pos)
                && let Some(pdu_name) = snmp_pdu_tag_name(pdu_tag)
            {
                return Some(format!("{ver_str} {pdu_name}"));
            }
            Some(String::from(ver_str))
        }
        3 => {
            if *payload.get(pos)? != 0x30 {
                return Some(String::from("SNMPv3"));
            }
            pos += 1;
            let global_len = read_ber_len(payload, &mut pos)?;
            pos = pos.checked_add(global_len)?;
            if *payload.get(pos)? != 0x04 {
                return Some(String::from("SNMPv3"));
            }
            pos += 1;
            let sec_len = read_ber_len(payload, &mut pos)?;
            pos = pos.checked_add(sec_len)?;
            match payload.get(pos).copied() {
                Some(0x04) => Some(String::from("SNMPv3 EncryptedPDU")),
                Some(0x30) => {
                    pos += 1;
                    let _scoped_len = read_ber_len(payload, &mut pos)?;
                    for _ in 0..2 {
                        if *payload.get(pos)? != 0x04 {
                            return Some(String::from("SNMPv3"));
                        }
                        pos += 1;
                        let s_len = read_ber_len(payload, &mut pos)?;
                        pos = pos.checked_add(s_len)?;
                    }
                    if let Some(&pdu_tag) = payload.get(pos)
                        && let Some(pdu_name) = snmp_pdu_tag_name(pdu_tag)
                    {
                        return Some(format!("SNMPv3 {pdu_name}"));
                    }
                    Some(String::from("SNMPv3"))
                }
                _ => Some(String::from("SNMPv3")),
            }
        }
        _ => None,
    }
}

/// Formats an optional everyday L7 detail suffix (` | ...`) for DNS, TLS, HTTP, and SNMP payloads.
pub(super) fn format_l7_detail_suffix(label: &str, payload: &[u8], is_tcp: bool) -> String {
    if payload.is_empty() {
        return String::new();
    }
    let detail = match label {
        "DNS" | "MDNS" | "LLMNR" => extract_dns_detail(payload, is_tcp),
        "TLS" => extract_tls_detail(payload),
        "HTTP" | "DOH" | "OCSP" | "NTLM" | "WEBSOCKET" => extract_http_detail(payload),
        "SNMP" | "SNMP1" | "SNMP2" | "SNMP3" => extract_snmp_detail(payload),
        _ => None,
    };
    match detail {
        Some(d) => format!(" | {d}"),
        None => String::new(),
    }
}
