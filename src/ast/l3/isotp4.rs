//! ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 905 / ISO/IEC 8073 (IANA 29). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Isotp4Spec {
    /// Length indicator (`li`, range/enum: `2..254`).
    pub li: Option<u8>,
    /// TPDU code (0xE0=CR, 0xD0=CC, 0x80=DR, 0xF0=DT, 0x60=AK) (`tpducode`, range/enum: `0..255`).
    pub tpducode: Option<u8>,
    /// Destination reference (`dstref`, range/enum: `0..65535`).
    pub dstref: Option<u16>,
    /// Source reference (`srcref`, range/enum: `0..65535`).
    pub srcref: Option<u16>,
    /// TPDU sequence number and EOT bit (0x80) (`tpdunr`, range/enum: `0..255`).
    pub tpdunr: Option<u8>,
    /// ISO 8073 Fletcher-16 checksum parameter (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
}

impl<'a> Isotp4Spec {
    /// Applies a single parsed `isotp4` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("li", FieldVal::U64(v)) => {
                self.li = Some(u8::try_from(*v).map_err(|_| "li out of range")?);
            }
            ("tpducode", FieldVal::U64(v)) => {
                self.tpducode = Some(u8::try_from(*v).map_err(|_| "tpducode out of range")?);
            }
            ("dstref", FieldVal::U64(v)) => {
                self.dstref = Some(u16::try_from(*v).map_err(|_| "dstref out of range")?);
            }
            ("srcref", FieldVal::U64(v)) => {
                self.srcref = Some(u16::try_from(*v).map_err(|_| "srcref out of range")?);
            }
            ("tpdunr", FieldVal::U64(v)) => {
                self.tpdunr = Some(u8::try_from(*v).map_err(|_| "tpdunr out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
