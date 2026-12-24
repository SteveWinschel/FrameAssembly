//! Nostr Relay Protocol (NIP-01) (`nostr`) Abstract Syntax Tree definitions.
//!
//! Standard: Nostr NIP-01 (<https://github.com/nostr-protocol/nips/blob/master/01.md>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Nostr Relay Protocol (NIP-01) (`nostr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NostrSpec<'a> {
    /// NIP-01 message type (`msgtype`, range/enum: `EVENT|REQ|CLOSE|OK|EOSE|NOTICE`).
    pub msgtype: Option<&'a str>,
    /// Subscription ID (`subid`, range/enum: `UTF-8`).
    pub subid: Option<&'a str>,
    /// Event SHA-256 ID (`eventid`, range/enum: `64 hex`).
    pub eventid: Option<&'a str>,
    /// Author x-only pubkey (`pubkey`, range/enum: `64 hex`).
    pub pubkey: Option<&'a str>,
    /// Event kind (`kind`, range/enum: `0..=65535`).
    pub kind: Option<u16>,
    /// Event content text (`content`, range/enum: `UTF-8`).
    pub content: Option<&'a str>,
    /// REQ filter JSON object (`filter`, range/enum: `JSON`).
    pub filter: Option<&'a str>,
}

impl<'a> NostrSpec<'a> {
    /// Applies a single parsed `nostr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("subid", FieldVal::Str(v)) => self.subid = Some(*v),
            ("eventid", FieldVal::Str(v)) => self.eventid = Some(*v),
            ("pubkey", FieldVal::Str(v)) => self.pubkey = Some(*v),
            ("kind", FieldVal::U64(v)) => {
                self.kind = Some(u16::try_from(*v).map_err(|_| "kind out of range")?);
            }
            ("content", FieldVal::Str(v)) => self.content = Some(*v),
            ("filter", FieldVal::Str(v)) => self.filter = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
