//! SAP Internet Graphic Server (SAP IGS) (`sapigs`) Abstract Syntax Tree definitions.
//!
//! Standard: SAP Internet Graphic Server (IGS) Binary Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SAP Internet Graphic Server (SAP IGS) (`sapigs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SapigsSpec<'a> {
    /// IGS function name (NUL-padded 32 bytes; e.g., ADM:STAT, CHART, XMLCHART) (`function`, range/enum: `1..32 ASCII chars`).
    pub function: Option<&'a str>,
    /// IGS listener identifier (NUL-padded 32 bytes) (`listener`, range/enum: `0..32 ASCII chars`).
    pub listener: Option<&'a str>,
    /// Calling host name (NUL-padded 81 bytes) (`hostname`, range/enum: `0..81 ASCII chars`).
    pub hostname: Option<&'a str>,
    /// 4-byte request/instance identifier (`igsid`, range/enum: `0..4 ASCII chars`).
    pub igsid: Option<&'a str>,
    /// Peer codepage ID (`pcodepage`, range/enum: `0..=65535`).
    pub pcodepage: Option<u32>,
    /// Local codepage ID (`codepage`, range/enum: `0..=65535`).
    pub codepage: Option<u32>,
    /// IGS execution mode byte (`mode`, range/enum: `0..=255`).
    pub mode: Option<u8>,
    /// IGS response return code (`returncode`, range/enum: `0..=4294967295`).
    pub returncode: Option<u32>,
    /// Number of attached data tables (`tables`, range/enum: `0..=65535`).
    pub tables: Option<u32>,
    /// Outer SAP NI 4-byte length prefix (auto-computed if omitted) (`nilength`, range/enum: `192..=65535`).
    pub nilength: Option<u32>,
    /// Trailing IGS command/table body (`data`, range/enum: `0..4096 bytes`).
    pub data: Option<&'a str>,
}

impl<'a> SapigsSpec<'a> {
    /// Applies a single parsed `sapigs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("function", FieldVal::Str(v)) => self.function = Some(*v),
            ("listener", FieldVal::Str(v)) => self.listener = Some(*v),
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("igsid", FieldVal::Str(v)) => self.igsid = Some(*v),
            ("pcodepage", FieldVal::U64(v)) => {
                self.pcodepage = Some(u32::try_from(*v).map_err(|_| "pcodepage out of range")?)
            }
            ("codepage", FieldVal::U64(v)) => {
                self.codepage = Some(u32::try_from(*v).map_err(|_| "codepage out of range")?)
            }
            ("mode", FieldVal::U64(v)) => {
                self.mode = Some(u8::try_from(*v).map_err(|_| "mode out of range")?)
            }
            ("returncode", FieldVal::U64(v)) => {
                self.returncode = Some(u32::try_from(*v).map_err(|_| "returncode out of range")?)
            }
            ("tables", FieldVal::U64(v)) => {
                self.tables = Some(u32::try_from(*v).map_err(|_| "tables out of range")?)
            }
            ("nilength", FieldVal::U64(v)) => {
                self.nilength = Some(u32::try_from(*v).map_err(|_| "nilength out of range")?)
            }
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
