//! Yahoo! Messenger Protocol (YMSG) (`ymsg`) Abstract Syntax Tree definitions.
//!
//! Standard: Yahoo! Messenger YMSG Binary-Header Protocol (TCP 5050). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Yahoo! Messenger Protocol (YMSG) (`ymsg`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct YmsgSpec<'a> {
    /// YMSG protocol version (`ymsgver`, range/enum: `9..20`).
    pub ymsgver: Option<u16>,
    /// Vendor ID word (`vendor`, range/enum: `0..65535`).
    pub vendor: Option<u16>,
    /// YMSG service/command ID (0x06=MESSAGE, 0x54=AUTHRESP, 0x57=AUTH, 0x5a=PING) (`service`, range/enum: `0..65535`).
    pub service: Option<u16>,
    /// Status field (0=available, 1=brb, 2=busy) (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// Session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Key 1/4 sender Yahoo ID (`sender`, range/enum: `utf8`).
    pub sender: Option<&'a str>,
    /// Key 5 recipient Yahoo ID (`recipient`, range/enum: `utf8`).
    pub recipient: Option<&'a str>,
    /// Key 14 IM message body (`msgtext`, range/enum: `utf8`).
    pub msgtext: Option<&'a str>,
    /// Key 94 auth challenge string (`challenge`, range/enum: `utf8`).
    pub challenge: Option<&'a str>,
    /// Arbitrary extra KV field key number (`pairkey`, range/enum: `0..65535`).
    pub pairkey: Option<u16>,
    /// Arbitrary extra KV field value (`pairval`, range/enum: `utf8`).
    pub pairval: Option<&'a str>,
}

impl<'a> YmsgSpec<'a> {
    /// Applies a single parsed `ymsg` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ymsgver", FieldVal::U64(v)) => {
                self.ymsgver = Some(u16::try_from(*v).map_err(|_| "ymsgver out of range")?)
            }
            ("vendor", FieldVal::U64(v)) => {
                self.vendor = Some(u16::try_from(*v).map_err(|_| "vendor out of range")?)
            }
            ("service", FieldVal::U64(v)) => {
                self.service = Some(u16::try_from(*v).map_err(|_| "service out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("sender", FieldVal::Str(v)) => self.sender = Some(*v),
            ("recipient", FieldVal::Str(v)) => self.recipient = Some(*v),
            ("msgtext", FieldVal::Str(v)) => self.msgtext = Some(*v),
            ("challenge", FieldVal::Str(v)) => self.challenge = Some(*v),
            ("pairkey", FieldVal::U64(v)) => {
                self.pairkey = Some(u16::try_from(*v).map_err(|_| "pairkey out of range")?)
            }
            ("pairval", FieldVal::Str(v)) => self.pairval = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
