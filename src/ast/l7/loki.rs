//! Grafana Loki HTTP Push/Query API (`loki`) Abstract Syntax Tree definitions.
//!
//! Standard: Grafana Loki HTTP API Spec (<https://grafana.com/docs/loki/latest/reference/loki-http-api/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Grafana Loki HTTP Push/Query API (`loki`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LokiSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// Loki API path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// X-Scope-OrgID header (`tenantid`, range/enum: `ASCII`).
    pub tenantid: Option<&'a str>,
    /// Stream labels (`labels`, range/enum: `ASCII`).
    pub labels: Option<&'a str>,
    /// Log entry line (`logline`, range/enum: `UTF-8`).
    pub logline: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// JSON payload override (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> LokiSpec<'a> {
    /// Applies a single parsed `loki` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("tenantid", FieldVal::Str(v)) => self.tenantid = Some(*v),
            ("labels", FieldVal::Str(v)) => self.labels = Some(*v),
            ("logline", FieldVal::Str(v)) => self.logline = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
