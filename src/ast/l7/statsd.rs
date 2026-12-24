//! StatsD Metrics Protocol (`statsd`) Abstract Syntax Tree definitions.
//!
//! Standard: Etsy StatsD Metric Specification (<https://github.com/statsd/statsd/blob/master/docs/metric_types.md>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// StatsD Metrics Protocol (`statsd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatsdSpec<'a> {
    /// Metric key name (`metric`, range/enum: `ASCII`).
    pub metric: Option<&'a str>,
    /// Metric value string (`value`, range/enum: `numeric`).
    pub value: Option<&'a str>,
    /// StatsD metric type code (`mtype`, range/enum: `c|g|ms|s|h`).
    pub mtype: Option<&'a str>,
    /// Optional sample rate (@0.1) (`samplerate`, range/enum: `0.0..1.0`).
    pub samplerate: Option<&'a str>,
    /// Optional DogStatsD tags (#k:v) (`tags`, range/enum: `ASCII`).
    pub tags: Option<&'a str>,
    /// Raw metric line override (`raw`, range/enum: `0..4096 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> StatsdSpec<'a> {
    /// Applies a single parsed `statsd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("metric", FieldVal::Str(v)) => self.metric = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("mtype", FieldVal::Str(v)) => self.mtype = Some(*v),
            ("samplerate", FieldVal::Str(v)) => self.samplerate = Some(*v),
            ("tags", FieldVal::Str(v)) => self.tags = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
