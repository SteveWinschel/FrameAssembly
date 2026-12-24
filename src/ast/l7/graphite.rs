//! Graphite Carbon Plaintext Protocol (`graphite`) Abstract Syntax Tree definitions.
//!
//! Standard: Graphite Feeding Your Data Spec (<https://graphite.readthedocs.io/en/latest/feeding-carbon.html>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Graphite Carbon Plaintext Protocol (`graphite`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphiteSpec<'a> {
    /// Dot-delimited metric path (`metric`, range/enum: `ASCII`).
    pub metric: Option<&'a str>,
    /// Sample value (`value`, range/enum: `numeric`).
    pub value: Option<&'a str>,
    /// Unix epoch seconds (`timestamp`, range/enum: `0..2^64-1`).
    pub timestamp: Option<u64>,
    /// Optional semicolon-delimited tags (`tags`, range/enum: `ASCII`).
    pub tags: Option<&'a str>,
    /// Raw plaintext line override (`raw`, range/enum: `0..4096 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> GraphiteSpec<'a> {
    /// Applies a single parsed `graphite` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("metric", FieldVal::Str(v)) => self.metric = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("tags", FieldVal::Str(v)) => self.tags = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
