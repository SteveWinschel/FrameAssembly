//! RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3175 §4 (IANA 134). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rsvpe2eiSpec {
    /// RSVP version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// RSVP header flags (`flags`, range/enum: `0..15`).
    pub flags: Option<u8>,
    /// RSVP message type (1=Path, 2=Resv, 3=PathErr, 4=ResvErr) (`msgtype`, range/enum: `1..255`).
    pub msgtype: Option<u8>,
    /// RFC 1071 message checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Sending TTL (`sendttl`, range/enum: `0..255`).
    pub sendttl: Option<u8>,
    /// Reserved byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// Total RSVP-E2E-IGNORE message length (`msglen`, range/enum: `8..65535`).
    pub msglen: Option<u16>,
}

impl<'a> Rsvpe2eiSpec {
    /// Applies a single parsed `rsvpe2ei` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("sendttl", FieldVal::U64(v)) => {
                self.sendttl = Some(u8::try_from(*v).map_err(|_| "sendttl out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
