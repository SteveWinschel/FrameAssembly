//! Extensible Messaging and Presence Protocol (XMPP) (`xmpp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6120 / RFC 6121 (IANA TCP 5222). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Extensible Messaging and Presence Protocol (XMPP) (`xmpp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmppSpec<'a> {
    /// XMPP top-level XML stanza type (`stanza`, range/enum: `stream|message|presence|iq|starttls|auth|features|closestream`).
    pub stanza: Option<&'a str>,
    /// Stream XML namespace (`xmlns`, range/enum: `utf8`).
    pub xmlns: Option<&'a str>,
    /// Stanza/stream 'to' JID (`jidto`, range/enum: `utf8`).
    pub jidto: Option<&'a str>,
    /// Stanza/stream 'from' JID (`jidfrom`, range/enum: `utf8`).
    pub jidfrom: Option<&'a str>,
    /// Stanza 'id' attribute (`stanzaid`, range/enum: `utf8`).
    pub stanzaid: Option<&'a str>,
    /// Stanza 'type' (get|set|result|error|chat|groupchat|subscribe) (`stanzatype`, range/enum: `utf8`).
    pub stanzatype: Option<&'a str>,
    /// Stream version attribute (`xmppver`, range/enum: `utf8`).
    pub xmppver: Option<&'a str>,
    /// Optional xml:lang attribute (`xmllang`, range/enum: `utf8`).
    pub xmllang: Option<&'a str>,
    /// Message &lt;body&gt; content (`bodytext`, range/enum: `utf8`).
    pub bodytext: Option<&'a str>,
    /// Message &lt;subject&gt; content (`subject`, range/enum: `utf8`).
    pub subject: Option<&'a str>,
    /// Presence &lt;show&gt; state (`show`, range/enum: `chat|away|xa|dnd`).
    pub show: Option<&'a str>,
    /// Presence &lt;status&gt; text (`statustext`, range/enum: `utf8`).
    pub statustext: Option<&'a str>,
    /// SASL mechanism name for &lt;auth&gt; (`saslmech`, range/enum: `PLAIN|SCRAM-SHA-1|SCRAM-SHA-256|EXTERNAL`).
    pub saslmech: Option<&'a str>,
    /// SASL base64 challenge/response content (`saslblob`, range/enum: `base64`).
    pub saslblob: Option<&'a str>,
}

impl<'a> XmppSpec<'a> {
    /// Applies a single parsed `xmpp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("stanza", FieldVal::Str(v)) => self.stanza = Some(*v),
            ("xmlns", FieldVal::Str(v)) => self.xmlns = Some(*v),
            ("jidto", FieldVal::Str(v)) => self.jidto = Some(*v),
            ("jidfrom", FieldVal::Str(v)) => self.jidfrom = Some(*v),
            ("stanzaid", FieldVal::Str(v)) => self.stanzaid = Some(*v),
            ("stanzatype", FieldVal::Str(v)) => self.stanzatype = Some(*v),
            ("xmppver", FieldVal::Str(v)) => self.xmppver = Some(*v),
            ("xmllang", FieldVal::Str(v)) => self.xmllang = Some(*v),
            ("bodytext", FieldVal::Str(v)) => self.bodytext = Some(*v),
            ("subject", FieldVal::Str(v)) => self.subject = Some(*v),
            ("show", FieldVal::Str(v)) => self.show = Some(*v),
            ("statustext", FieldVal::Str(v)) => self.statustext = Some(*v),
            ("saslmech", FieldVal::Str(v)) => self.saslmech = Some(*v),
            ("saslblob", FieldVal::Str(v)) => self.saslblob = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
