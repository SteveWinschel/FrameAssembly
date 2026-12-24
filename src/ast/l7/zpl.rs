//! Zebra Programming Language (ZPL II) (`zpl`) Abstract Syntax Tree definitions.
//!
//! Standard: Zebra ZPL II Programming Guide (<https://www.zebra.com/content/dam/zebra_new_ia/en-us/manuals/printers/common/programming/zpl-zbi2-pm-en.pdf>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Zebra Programming Language (ZPL II) (`zpl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZplSpec<'a> {
    /// Field origin X dots (^FO) (`x`, range/enum: `0..=32000`).
    pub x: Option<u32>,
    /// Field origin Y dots (^FO) (`y`, range/enum: `0..=32000`).
    pub y: Option<u32>,
    /// Font orientation (`font`, range/enum: `N|R|I|B`).
    pub font: Option<&'a str>,
    /// Font height dots (`height`, range/enum: `10..=32000`).
    pub height: Option<u16>,
    /// Font width dots (`width`, range/enum: `10..=32000`).
    pub width: Option<u16>,
    /// Label text (^FD) (`text`, range/enum: `UTF-8`).
    pub text: Option<&'a str>,
    /// Print quantity (^PQ) (`qty`, range/enum: `0..=99999999`).
    pub qty: Option<u32>,
    /// Full ZPL override (`raw`, range/enum: `0..8192 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> ZplSpec<'a> {
    /// Applies a single parsed `zpl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("x", FieldVal::U64(v)) => {
                self.x = Some(u32::try_from(*v).map_err(|_| "x out of range")?);
            }
            ("y", FieldVal::U64(v)) => {
                self.y = Some(u32::try_from(*v).map_err(|_| "y out of range")?);
            }
            ("font", FieldVal::Str(v)) => self.font = Some(*v),
            ("height", FieldVal::U64(v)) => {
                self.height = Some(u16::try_from(*v).map_err(|_| "height out of range")?);
            }
            ("width", FieldVal::U64(v)) => {
                self.width = Some(u16::try_from(*v).map_err(|_| "width out of range")?);
            }
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            ("qty", FieldVal::U64(v)) => {
                self.qty = Some(u32::try_from(*v).map_err(|_| "qty out of range")?);
            }
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
