//! ESA Enhanced Header Space (EHS) (`ehs`) Abstract Syntax Tree definitions.
//!
//! Standard: NASA/ESA Enhanced HOSC System (EHS) Protocol. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ESA Enhanced Header Space (EHS) (`ehs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EhsSpec {
    /// EHS header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Mission project code (`project`, range/enum: `0..15`).
    pub project: Option<u8>,
    /// Support mode nibble (`supportmode`, range/enum: `0..15`).
    pub supportmode: Option<u8>,
    /// Data mode nibble (`datamode`, range/enum: `0..15`).
    pub datamode: Option<u8>,
    /// Mission identifier (`mission`, range/enum: `0..255`).
    pub mission: Option<u8>,
    /// EHS encapsulated protocol (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// Telemetry data unit (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> EhsSpec {
    /// Applies a single parsed `ehs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("project", FieldVal::U64(v)) => {
                self.project = Some(u8::try_from(*v).map_err(|_| "project out of range")?);
            }
            ("supportmode", FieldVal::U64(v)) => {
                self.supportmode = Some(u8::try_from(*v).map_err(|_| "supportmode out of range")?);
            }
            ("datamode", FieldVal::U64(v)) => {
                self.datamode = Some(u8::try_from(*v).map_err(|_| "datamode out of range")?);
            }
            ("mission", FieldVal::U64(v)) => {
                self.mission = Some(u8::try_from(*v).map_err(|_| "mission out of range")?);
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
