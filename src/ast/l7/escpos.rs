//! Epson ESC/POS Thermal Receipt Printer (`escpos`) Abstract Syntax Tree definitions.
//!
//! Standard: Epson ESC/POS Application Programming Guide (<https://download4.epson.biz/sec_pubs/pos/reference_en/escpos/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Epson ESC/POS Thermal Receipt Printer (`escpos`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EscposSpec<'a> {
    /// Emit ESC @ initialize command (`init`, range/enum: `true|false`).
    pub init: Option<bool>,
    /// ESC a justification (0=left, 1=center, 2=right) (`align`, range/enum: `0..=2`).
    pub align: Option<u8>,
    /// ESC E emphasized mode (`bold`, range/enum: `true|false`).
    pub bold: Option<bool>,
    /// Append GS V 0 full paper cut (`cut`, range/enum: `true|false`).
    pub cut: Option<bool>,
    /// ESC d line feed count (`feed`, range/enum: `0..=255`).
    pub feed: Option<u8>,
    /// Printable receipt text (`text`, range/enum: `UTF-8`).
    pub text: Option<&'a str>,
    /// Raw ESC/POS byte stream (`raw`, range/enum: `0..8192 bytes`).
    pub raw: Option<Vec<u8>>,
}

impl<'a> EscposSpec<'a> {
    /// Applies a single parsed `escpos` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("init", FieldVal::Bool(v)) => self.init = Some(*v),
            ("init", FieldVal::Flag) => self.init = Some(true),
            ("align", FieldVal::U64(v)) => {
                self.align = Some(u8::try_from(*v).map_err(|_| "align out of range")?);
            }
            ("bold", FieldVal::Bool(v)) => self.bold = Some(*v),
            ("bold", FieldVal::Flag) => self.bold = Some(true),
            ("cut", FieldVal::Bool(v)) => self.cut = Some(*v),
            ("cut", FieldVal::Flag) => self.cut = Some(true),
            ("feed", FieldVal::U64(v)) => {
                self.feed = Some(u8::try_from(*v).map_err(|_| "feed out of range")?);
            }
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            ("raw", FieldVal::Bytes(v)) => self.raw = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
