//! Fluentd Forward Protocol v1 (`fluentd`) Abstract Syntax Tree definitions.
//!
//! Standard: Fluentd Forward Protocol v1 Spec (<https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Fluentd Forward Protocol v1 (`fluentd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FluentdSpec<'a> {
    /// Forward v1 mode (`mode`, range/enum: `message|forward|packed`).
    pub mode: Option<&'a str>,
    /// Event tag string (`tag`, range/enum: `ASCII`).
    pub tag: Option<&'a str>,
    /// Unix event timestamp (`evtime`, range/enum: `0..2^32-1`).
    pub evtime: Option<u32>,
    /// Value for 'msg' record field (`record`, range/enum: `UTF-8`).
    pub record: Option<&'a str>,
    /// Optional ACK chunk ID (`chunk`, range/enum: `base64`).
    pub chunk: Option<&'a str>,
    /// Raw MessagePack frame override (`rawmp`, range/enum: `0..8192 bytes`).
    pub rawmp: Option<Vec<u8>>,
}

impl<'a> FluentdSpec<'a> {
    /// Applies a single parsed `fluentd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            ("tag", FieldVal::Str(v)) => self.tag = Some(*v),
            ("evtime", FieldVal::U64(v)) => {
                self.evtime = Some(u32::try_from(*v).map_err(|_| "evtime out of range")?);
            }
            ("record", FieldVal::Str(v)) => self.record = Some(*v),
            ("chunk", FieldVal::Str(v)) => self.chunk = Some(*v),
            ("rawmp", FieldVal::Bytes(v)) => self.rawmp = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
