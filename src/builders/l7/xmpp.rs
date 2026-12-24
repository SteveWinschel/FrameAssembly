//! Extensible Messaging and Presence Protocol (XMPP) (`xmpp`) wire payload builder.
//!
//! Standard: RFC 6120 / RFC 6121 (TCP 5222 / 5269).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::XmppSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xmpp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    b"<stream:stream to='example.com' xmlns='jabber:client' version='1.0'>";

/// Appends an XML single-quoted attribute when `val` is non-empty.
fn push_attr(out: &mut String, name: &str, val: Option<&str>) {
    if let Some(v) = val
        && !v.is_empty()
    {
        let _ = write!(out, " {name}='{v}'");
    }
}

/// Appends a child XML element when `val` is non-empty.
fn push_elem(out: &mut String, tag: &str, val: Option<&str>) {
    if let Some(v) = val
        && !v.is_empty()
    {
        let _ = write!(out, "<{tag}>{v}</{tag}>");
    }
}

/// Builds an `xmpp` wire payload from `spec` and `payload_bytes`.
pub fn build_xmpp_payload(
    _ctx: &WireContext<'_>,
    spec: &XmppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == XmppSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let stanza = spec.stanza.unwrap_or("stream");
    let mut xml = String::new();
    match stanza {
        "closestream" => xml.push_str("</stream:stream>"),
        "starttls" => {
            xml.push_str("<starttls xmlns='");
            xml.push_str(spec.xmlns.unwrap_or("urn:ietf:params:xml:ns:xmpp-tls"));
            xml.push_str("'/>");
        }
        "features" => {
            xml.push_str("<stream:features/>");
        }
        "auth" => {
            xml.push_str("<auth xmlns='");
            xml.push_str(spec.xmlns.unwrap_or("urn:ietf:params:xml:ns:xmpp-sasl"));
            xml.push('\'');
            push_attr(&mut xml, "mechanism", spec.saslmech);
            if let Some(blob) = spec.saslblob
                && !blob.is_empty()
            {
                let _ = write!(xml, ">{blob}</auth>");
            } else {
                xml.push_str("/>");
            }
        }
        "message" | "presence" | "iq" => {
            let _ = write!(xml, "<{stanza}");
            push_attr(&mut xml, "to", spec.jidto);
            push_attr(&mut xml, "from", spec.jidfrom);
            push_attr(&mut xml, "id", spec.stanzaid);
            push_attr(&mut xml, "type", spec.stanzatype);
            push_attr(&mut xml, "xml:lang", spec.xmllang);
            if spec.xmlns.is_some() {
                push_attr(&mut xml, "xmlns", spec.xmlns);
            }
            let mut inner = String::new();
            push_elem(&mut inner, "subject", spec.subject);
            push_elem(&mut inner, "body", spec.bodytext);
            push_elem(&mut inner, "show", spec.show);
            push_elem(&mut inner, "status", spec.statustext);
            if inner.is_empty() {
                xml.push_str("/>");
            } else {
                let _ = write!(xml, ">{inner}</{stanza}>");
            }
        }
        _ => {
            xml.push_str("<stream:stream");
            push_attr(&mut xml, "to", Some(spec.jidto.unwrap_or("example.com")));
            push_attr(&mut xml, "from", spec.jidfrom);
            push_attr(&mut xml, "id", spec.stanzaid);
            push_attr(&mut xml, "type", spec.stanzatype);
            push_attr(
                &mut xml,
                "xmlns",
                Some(spec.xmlns.unwrap_or("jabber:client")),
            );
            push_attr(&mut xml, "version", Some(spec.xmppver.unwrap_or("1.0")));
            push_attr(&mut xml, "xml:lang", spec.xmllang);
            xml.push('>');
        }
    }

    let mut out = Vec::with_capacity(xml.len() + payload_bytes.len());
    out.extend_from_slice(xml.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
