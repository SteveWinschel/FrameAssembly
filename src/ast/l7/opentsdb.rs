//! OpenTSDB Telnet Put Protocol (`opentsdb`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenTSDB Telnet API Spec (<http://opentsdb.net/docs/build/html/api_telnet/index.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// OpenTSDB Telnet Put Protocol (`opentsdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpentsdbSpec<'a> {
    /// OpenTSDB telnet verb (`command`, range/enum: `put|stats|version|diediedie|dropcaches`).
    pub command: Option<&'a str>,
    /// Metric name (`metric`, range/enum: `ASCII`).
    pub metric: Option<&'a str>,
    /// Unix epoch seconds/ms (`timestamp`, range/enum: `0..2^64-1`).
    pub timestamp: Option<u64>,
    /// Sample value (`value`, range/enum: `numeric`).
    pub value: Option<&'a str>,
    /// Space-separated key=value tags (`tags`, range/enum: `ASCII`).
    pub tags: Option<&'a str>,
    /// Raw command line override (`raw`, range/enum: `0..4096 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> OpentsdbSpec<'a> {
    /// Applies a single parsed `opentsdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("metric", FieldVal::Str(v)) => self.metric = Some(*v),
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("tags", FieldVal::Str(v)) => self.tags = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
