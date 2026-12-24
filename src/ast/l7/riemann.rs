//! Riemann Event Stream Protocol (`riemann`) Abstract Syntax Tree definitions.
//!
//! Standard: Riemann Protobuf Wire Protocol (riemann.io, TCP 5555). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Riemann Event Stream Protocol (`riemann`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RiemannSpec<'a> {
    /// Big-endian Protobuf frame length (`length`, range/enum: `1..65535`).
    pub length: Option<u32>,
    /// Riemann Msg.ok field (`ok`, range/enum: `true|false`).
    pub ok: Option<bool>,
    /// Optional Msg.error text (`error`, range/enum: `UTF-8`).
    pub error: Option<&'a str>,
    /// Optional Event.host (`evhost`, range/enum: `UTF-8`).
    pub evhost: Option<&'a str>,
    /// Optional Event.service (`service`, range/enum: `UTF-8`).
    pub service: Option<&'a str>,
    /// Optional Event.state (`state`, range/enum: `UTF-8`).
    pub state: Option<&'a str>,
    /// Optional Event.metric_f (`metric`, range/enum: `float`).
    pub metric: Option<u32>,
    /// Optional Event.ttl (`evttl`, range/enum: `float`).
    pub evttl: Option<u32>,
    /// Raw Protobuf Msg bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RiemannSpec<'a> {
    /// Applies a single parsed `riemann` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("ok", FieldVal::Bool(v)) => self.ok = Some(*v),
            ("ok", FieldVal::Flag) => self.ok = Some(true),
            ("error", FieldVal::Str(v)) => self.error = Some(*v),
            ("evhost", FieldVal::Str(v)) => self.evhost = Some(*v),
            ("service", FieldVal::Str(v)) => self.service = Some(*v),
            ("state", FieldVal::Str(v)) => self.state = Some(*v),
            ("metric", FieldVal::U64(v)) => {
                self.metric = Some(u32::try_from(*v).map_err(|_| "metric out of range")?);
            }
            ("evttl", FieldVal::U64(v)) => {
                self.evttl = Some(u32::try_from(*v).map_err(|_| "evttl out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
