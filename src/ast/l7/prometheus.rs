//! Prometheus / OpenMetrics Text Exposition (`prometheus`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenMetrics 1.0 / RFC 9308-style Text Format (<https://github.com/OpenObservability/OpenMetrics/blob/main/specification/OpenMetrics.md>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Prometheus / OpenMetrics Text Exposition (`prometheus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrometheusSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// Scrape path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status (200 for exposition response) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Metric family name (`metric`, range/enum: `ASCII`).
    pub metric: Option<&'a str>,
    /// Metric TYPE annotation (`mtype`, range/enum: `counter|gauge|histogram|summary|info`).
    pub mtype: Option<&'a str>,
    /// Label set '{k="v"}' (`labels`, range/enum: `ASCII`).
    pub labels: Option<&'a str>,
    /// Sample value (`value`, range/enum: `numeric`).
    pub value: Option<&'a str>,
    /// Full exposition text body (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
}

impl<'a> PrometheusSpec<'a> {
    /// Applies a single parsed `prometheus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("metric", FieldVal::Str(v)) => self.metric = Some(*v),
            ("mtype", FieldVal::Str(v)) => self.mtype = Some(*v),
            ("labels", FieldVal::Str(v)) => self.labels = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
