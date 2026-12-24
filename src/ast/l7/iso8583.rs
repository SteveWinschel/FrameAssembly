//! ISO 8583-1 Financial Card Message (`iso8583`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 8583-1 (Financial Transaction Card Originated Messages). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ISO 8583-1 Financial Card Message (`iso8583`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iso8583Spec<'a> {
    /// Message Type Indicator (e.g., 0100 Auth, 0200 Financial, 0800 Network Mgmt) (`mti`, range/enum: `4 digits`).
    pub mti: Option<&'a str>,
    /// Primary 64-bit bitmap in ASCII hex (`bitmap1`, range/enum: `16 hex chars`).
    pub bitmap1: Option<&'a str>,
    /// Optional secondary 64-bit bitmap when bit 1 is set (`bitmap2`, range/enum: `0 or 16 hex chars`).
    pub bitmap2: Option<&'a str>,
    /// Serialized ISO 8583 data element bytes following bitmap (`fields`, range/enum: `0..1024 bytes`).
    pub fields: Option<&'a str>,
    /// Use big-endian 2-byte length prefix (default LE matches sharkd) (`bigendian`, range/enum: `flag`).
    pub bigendian: Option<bool>,
}

impl<'a> Iso8583Spec<'a> {
    /// Applies a single parsed `iso8583` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mti", FieldVal::Str(v)) => self.mti = Some(*v),
            ("bitmap1", FieldVal::Str(v)) => self.bitmap1 = Some(*v),
            ("bitmap2", FieldVal::Str(v)) => self.bitmap2 = Some(*v),
            ("fields", FieldVal::Str(v)) => self.fields = Some(*v),
            ("bigendian", FieldVal::Bool(v)) => self.bigendian = Some(*v),
            ("bigendian", FieldVal::Flag) => self.bigendian = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
