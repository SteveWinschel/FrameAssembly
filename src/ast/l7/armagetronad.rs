//! Armagetron Advanced Game Protocol (`armagetronad`) Abstract Syntax Tree definitions.
//!
//! Standard: Armagetron Advanced Network Protocol (UDP 4533-4534). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Armagetron Advanced Game Protocol (`armagetronad`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArmagetronadSpec {
    /// Message descriptor ID (`descid`, range/enum: `0..65535`).
    pub descid: Option<u16>,
    /// Reliable message ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Payload length in 16-bit words (`datalen`, range/enum: `0..700`).
    pub datalen: Option<u16>,
    /// Client/server sender ID (`senderid`, range/enum: `0..65535`).
    pub senderid: Option<u16>,
    /// Serialized message body (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ArmagetronadSpec {
    /// Applies a single parsed `armagetronad` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("descid", FieldVal::U64(v)) => {
                self.descid = Some(u16::try_from(*v).map_err(|_| "descid out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("senderid", FieldVal::U64(v)) => {
                self.senderid = Some(u16::try_from(*v).map_err(|_| "senderid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
