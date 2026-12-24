//! SICK CoLA B (Binary Sensor Command Language) (`sickcolab`) Abstract Syntax Tree definitions.
//!
//! Standard: SICK CoLA-B (SOPAS) Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SICK CoLA B (Binary Sensor Command Language) (`sickcolab`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SickcolabSpec<'a> {
    /// CoLA binary command prefix (`cmdtype`, range/enum: `srn|swn|smn|sen|sra|swa|sma|sea|ssn|sfa`).
    pub cmdtype: Option<&'a str>,
    /// SOPAS command or variable name (`command`, range/enum: `1..=64 ASCII`).
    pub command: Option<&'a str>,
    /// Binary command argument bytes (`args`, range/enum: `0..=1024 bytes`).
    pub args: Option<Vec<u8>>,
    /// Invert trailing XOR checksum byte for negative testing (`badxor`, range/enum: `true|false`).
    pub badxor: Option<bool>,
    /// Optional SOPAS binary index (`index`, range/enum: `0..=65535`).
    pub index: Option<u16>,
    /// Access mode user level (`userlevel`, range/enum: `0..=4`).
    pub userlevel: Option<u8>,
    /// Optional access mode password hash (`passwordhash`, range/enum: `0..=4 bytes`).
    pub passwordhash: Option<Vec<u8>>,
    /// CoLA sFA fault code (`faultcode`, range/enum: `0..=65535`).
    pub faultcode: Option<u16>,
    /// Override raw binary body inside 0x02020202 header and XOR byte (`raw`, range/enum: `0..=1024 bytes`).
    pub raw: Option<Vec<u8>>,
    /// Override XOR byte when explicit testing requested (`checksumxor`, range/enum: `0..=255`).
    pub checksumxor: Option<u8>,
}

impl<'a> SickcolabSpec<'a> {
    /// Applies a single parsed `sickcolab` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmdtype", FieldVal::Str(v)) => self.cmdtype = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("args", FieldVal::Bytes(v)) => self.args = Some(v.clone()),
            ("badxor", FieldVal::Bool(v)) => self.badxor = Some(*v),
            ("badxor", FieldVal::Flag) => self.badxor = Some(true),
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u16::try_from(*v).map_err(|_| "index out of range")?)
            }
            ("userlevel", FieldVal::U64(v)) => {
                self.userlevel = Some(u8::try_from(*v).map_err(|_| "userlevel out of range")?)
            }
            ("passwordhash", FieldVal::Bytes(v)) => self.passwordhash = Some(v.clone()),
            ("faultcode", FieldVal::U64(v)) => {
                self.faultcode = Some(u16::try_from(*v).map_err(|_| "faultcode out of range")?)
            }
            ("raw", FieldVal::Bytes(v)) => self.raw = Some(v.clone()),
            ("checksumxor", FieldVal::U64(v)) => {
                self.checksumxor = Some(u8::try_from(*v).map_err(|_| "checksumxor out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
