//! Local Mail Transfer Protocol (LMTP) (`lmtp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2033 (<https://datatracker.ietf.org/doc/html/rfc2033>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::LmtpSpec;
use crate::builders::WireContext;

/// Builds an `lmtp` wire payload from `spec` and `payload_bytes`.
pub fn build_lmtp_payload(
    _ctx: &WireContext<'_>,
    spec: &LmtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut s = String::new();
    let status = spec.status.unwrap_or(0);
    if status != 0 {
        let _ = write!(s, "{status} {}\r\n", spec.message.unwrap_or("OK"));
    } else {
        let cmd = spec.command.unwrap_or("LHLO");
        match cmd {
            "LHLO" => {
                let _ = write!(s, "LHLO {}\r\n", spec.domain.unwrap_or("mail.example.test"));
            }
            "MAIL" => {
                let _ = write!(s, "MAIL FROM:<{}>\r\n", spec.mailfrom.unwrap_or(""));
            }
            "RCPT" => {
                let _ = write!(s, "RCPT TO:<{}>\r\n", spec.rcptto.unwrap_or(""));
            }
            "DATA" => {
                if let Some(d) = spec.data
                    && !d.is_empty()
                {
                    let dec = crate::parser::unescape_string(d).unwrap_or_else(|_| String::from(d));
                    let _ = write!(s, "DATA\r\n{dec}\r\n.\r\n");
                } else {
                    s.push_str("DATA\r\n");
                }
            }
            _ => {
                let _ = write!(s, "{cmd}\r\n");
            }
        }
    }
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
