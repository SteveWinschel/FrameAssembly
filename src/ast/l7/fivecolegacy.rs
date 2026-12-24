//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) Abstract Syntax Tree definitions.
//!
//! Standard: FiveCo Legacy Register Access spec (UDP 7010 / TCP 8004,8010). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// FiveCo Legacy Register Access Protocol (`fivecolegacy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FivecolegacySpec {
    /// Function code (1=I2C read) (`fct`, range/enum: `0..255`).
    pub fct: Option<u8>,
    /// Target register/transaction ID (`regid`, range/enum: `0..255`).
    pub regid: Option<u8>,
    /// Six-byte fixed FiveCo header (`header`, range/enum: `6B`).
    pub header: Option<Vec<u8>>,
    /// Payload byte length (`datalen`, range/enum: `0..1460`).
    pub datalen: Option<u16>,
    /// Register data bytes (`data`, range/enum: `0..1460B`).
    pub data: Option<Vec<u8>>,
    /// 16-bit little-endian checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
}

impl<'a> FivecolegacySpec {
    /// Applies a single parsed `fivecolegacy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("fct", FieldVal::U64(v)) => {
                self.fct = Some(u8::try_from(*v).map_err(|_| "fct out of range")?);
            }
            ("regid", FieldVal::U64(v)) => {
                self.regid = Some(u8::try_from(*v).map_err(|_| "regid out of range")?);
            }
            ("header", FieldVal::Bytes(v)) => self.header = Some(v.clone()),
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
