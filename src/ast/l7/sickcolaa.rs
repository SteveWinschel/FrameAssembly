//! SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`) Abstract Syntax Tree definitions.
//!
//! Standard: SICK CoLA-A (SOPAS) Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SickcolaaSpec<'a> {
    /// CoLA ASCII command prefix (read/write/method/event/answer/fault) (`cmdtype`, range/enum: `srn|swn|smn|sen|sra|swa|sma|sea|ssn|sfa`).
    pub cmdtype: Option<&'a str>,
    /// SOPAS command or variable name (`command`, range/enum: `1..=64 ASCII`).
    pub command: Option<&'a str>,
    /// Space-separated command arguments (`args`, range/enum: `0..=512 ASCII`).
    pub args: Option<&'a str>,
    /// Optional SOPAS variable index (when using sRI/sWI style) (`index`, range/enum: `0..=65535`).
    pub index: Option<u16>,
    /// Start-of-text framing byte (default 0x02) (`stx`, range/enum: `0..=255`).
    pub stx: Option<u8>,
    /// End-of-text framing byte (default 0x03) (`etx`, range/enum: `0..=255`).
    pub etx: Option<u8>,
    /// CoLA sFA fault code (`faultcode`, range/enum: `0..=65535`).
    pub faultcode: Option<u16>,
    /// SOPAS SetAccessMode user level (`userlevel`, range/enum: `0..=4`).
    pub userlevel: Option<u8>,
    /// Optional access mode password hash (`passwordhash`, range/enum: `0..=4 bytes`).
    pub passwordhash: Option<Vec<u8>>,
    /// Override full ASCII body between STX and ETX (`raw`, range/enum: `0..=1024 ASCII`).
    pub raw: Option<&'a str>,
}

impl<'a> SickcolaaSpec<'a> {
    /// Applies a single parsed `sickcolaa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmdtype", FieldVal::Str(v)) => self.cmdtype = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("args", FieldVal::Str(v)) => self.args = Some(*v),
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u16::try_from(*v).map_err(|_| "index out of range")?)
            }
            ("stx", FieldVal::U64(v)) => {
                self.stx = Some(u8::try_from(*v).map_err(|_| "stx out of range")?)
            }
            ("etx", FieldVal::U64(v)) => {
                self.etx = Some(u8::try_from(*v).map_err(|_| "etx out of range")?)
            }
            ("faultcode", FieldVal::U64(v)) => {
                self.faultcode = Some(u16::try_from(*v).map_err(|_| "faultcode out of range")?)
            }
            ("userlevel", FieldVal::U64(v)) => {
                self.userlevel = Some(u8::try_from(*v).map_err(|_| "userlevel out of range")?)
            }
            ("passwordhash", FieldVal::Bytes(v)) => self.passwordhash = Some(v.clone()),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
