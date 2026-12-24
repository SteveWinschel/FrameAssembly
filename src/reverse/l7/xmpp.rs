//! Extensible Messaging and Presence Protocol (XMPP) (`xmpp`) reverse decompiler.
//!
//! Standard: RFC 6120 / RFC 6121 (TCP 5222 / 5269).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Extracts the value of an XML attribute `name='...'` or `name="..."` from `tag`.
fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = tag;
    while let Some(pos) = rest.find(name) {
        let before = rest.get(..pos)?;
        let prev_ok = before
            .bytes()
            .next_back()
            .is_some_and(|b| b.is_ascii_whitespace());
        let after = rest.get(pos + name.len()..)?;
        if prev_ok
            && let Some(val_start) = after.strip_prefix('=')
            && let Some(quote) = val_start.bytes().next()
            && matches!(quote, b'\'' | b'"')
        {
            let inner = val_start.get(1..)?;
            let end = inner.find(char::from(quote))?;
            return inner.get(..end);
        }
        rest = after;
    }
    None
}

/// Extracts the text content of `<elem>...</elem>` from `xml`.
fn xml_elem<'a>(xml: &'a str, elem: &str) -> Option<&'a str> {
    let open = alloc::format!("<{elem}>");
    let close = alloc::format!("</{elem}>");
    let start = xml.find(&open)?.checked_add(open.len())?;
    let end = xml.get(start..)?.find(&close)?;
    xml.get(start..start + end)
}

/// Attempts to dissect an `xmpp` XML stanza back into canonical `.frasm` tokens.
pub(crate) fn dissect_xmpp(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let trimmed = text.trim_start();
    let (stanza, open_end) = if trimmed.starts_with("</stream:stream>") {
        ("closestream", "</stream:stream>".len())
    } else if trimmed.starts_with("<stream:features/>") {
        ("features", "<stream:features/>".len())
    } else if trimmed.starts_with("<stream:stream") {
        ("stream", trimmed.find('>')? + 1)
    } else if trimmed.starts_with("<starttls") {
        ("starttls", trimmed.find('>')? + 1)
    } else if trimmed.starts_with("<auth") {
        if let Some(sc) = trimmed.find("/>")
            && sc < trimmed.find('>').unwrap_or(usize::MAX)
        {
            ("auth", sc + 2)
        } else {
            ("auth", trimmed.find("</auth>")? + "</auth>".len())
        }
    } else if let Some((st, close)) = [
        ("message", "</message>"),
        ("presence", "</presence>"),
        ("iq", "</iq>"),
    ]
    .into_iter()
    .find(|(s, _)| trimmed.starts_with(&alloc::format!("<{s}")))
    {
        let gt = trimmed.find('>')?;
        if trimmed.get(..=gt)?.ends_with("/>") {
            (st, gt + 1)
        } else {
            (st, trimmed.find(close)? + close.len())
        }
    } else {
        return None;
    };

    let elem_slice = trimmed.get(..open_end)?;
    let head_end = elem_slice.find('>')?;
    let head = elem_slice.get(..=head_end)?;

    let mut tokens = String::from("xmpp");
    push_str_if(&mut tokens, "stanza", stanza, "stream");

    match stanza {
        "stream" => {
            if let Some(v) = xml_attr(head, "xmlns") {
                push_str_if(&mut tokens, "xmlns", v, "jabber:client");
            }
            if let Some(v) = xml_attr(head, "to") {
                push_str_if(&mut tokens, "jidto", v, "example.com");
            }
            if let Some(v) = xml_attr(head, "from") {
                push_str_if(&mut tokens, "jidfrom", v, "");
            }
            if let Some(v) = xml_attr(head, "id") {
                push_str_if(&mut tokens, "stanzaid", v, "");
            }
            if let Some(v) = xml_attr(head, "type") {
                push_str_if(&mut tokens, "stanzatype", v, "");
            }
            if let Some(v) = xml_attr(head, "version") {
                push_str_if(&mut tokens, "xmppver", v, "1.0");
            }
            if let Some(v) = xml_attr(head, "xml:lang") {
                push_str_if(&mut tokens, "xmllang", v, "");
            }
        }
        "starttls" => {
            if let Some(v) = xml_attr(head, "xmlns") {
                push_str_if(&mut tokens, "xmlns", v, "urn:ietf:params:xml:ns:xmpp-tls");
            }
        }
        "auth" => {
            if let Some(v) = xml_attr(head, "xmlns") {
                push_str_if(&mut tokens, "xmlns", v, "urn:ietf:params:xml:ns:xmpp-sasl");
            }
            if let Some(v) = xml_attr(head, "mechanism") {
                push_str_if(&mut tokens, "saslmech", v, "");
            }
            if !head.ends_with("/>")
                && let Some(end_tag) = elem_slice.find("</auth>")
            {
                let blob = elem_slice.get(head_end + 1..end_tag)?;
                push_str_if(&mut tokens, "saslblob", blob, "");
            }
        }
        "message" | "presence" | "iq" => {
            if let Some(v) = xml_attr(head, "xmlns") {
                push_str_if(&mut tokens, "xmlns", v, "");
            }
            if let Some(v) = xml_attr(head, "to") {
                push_str_if(&mut tokens, "jidto", v, "");
            }
            if let Some(v) = xml_attr(head, "from") {
                push_str_if(&mut tokens, "jidfrom", v, "");
            }
            if let Some(v) = xml_attr(head, "id") {
                push_str_if(&mut tokens, "stanzaid", v, "");
            }
            if let Some(v) = xml_attr(head, "type") {
                push_str_if(&mut tokens, "stanzatype", v, "");
            }
            if let Some(v) = xml_attr(head, "xml:lang") {
                push_str_if(&mut tokens, "xmllang", v, "");
            }
            if let Some(v) = xml_elem(elem_slice, "body") {
                push_str_if(&mut tokens, "bodytext", v, "");
            }
            if let Some(v) = xml_elem(elem_slice, "subject") {
                push_str_if(&mut tokens, "subject", v, "");
            }
            if let Some(v) = xml_elem(elem_slice, "show") {
                push_str_if(&mut tokens, "show", v, "");
            }
            if let Some(v) = xml_elem(elem_slice, "status") {
                push_str_if(&mut tokens, "statustext", v, "");
            }
        }
        _ => {}
    }

    let residual = trimmed.get(open_end..)?.as_bytes().to_vec();
    Some(ProtocolDissection {
        protocol: Protocol::Xmpp,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
