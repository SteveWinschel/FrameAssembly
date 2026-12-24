//! InfluxDB Line Protocol (HTTP/UDP) (`influxline`) Abstract Syntax Tree definitions.
//!
//! Standard: InfluxDB v2/v3 Line Protocol (<https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// InfluxDB Line Protocol (HTTP/UDP) (`influxline`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InfluxlineSpec<'a> {
    /// HTTP method (`method`, range/enum: `POST`).
    pub method: Option<&'a str>,
    /// InfluxDB org query param (`org`, range/enum: `ASCII`).
    pub org: Option<&'a str>,
    /// InfluxDB bucket query param (`bucket`, range/enum: `ASCII`).
    pub bucket: Option<&'a str>,
    /// Timestamp precision (`precision`, range/enum: `ns|us|ms|s`).
    pub precision: Option<&'a str>,
    /// Measurement name (`measurement`, range/enum: `ASCII`).
    pub measurement: Option<&'a str>,
    /// Comma-separated tag k=v pairs (`tags`, range/enum: `ASCII`).
    pub tags: Option<&'a str>,
    /// Comma-separated field k=v pairs (`fields`, range/enum: `ASCII`).
    pub fields: Option<&'a str>,
    /// Line timestamp (`timestamp`, range/enum: `0..2^64-1`).
    pub timestamp: Option<u64>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP response status (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> InfluxlineSpec<'a> {
    /// Applies a single parsed `influxline` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("org", FieldVal::Str(v)) => self.org = Some(*v),
            ("bucket", FieldVal::Str(v)) => self.bucket = Some(*v),
            ("precision", FieldVal::Str(v)) => self.precision = Some(*v),
            ("measurement", FieldVal::Str(v)) => self.measurement = Some(*v),
            ("tags", FieldVal::Str(v)) => self.tags = Some(*v),
            ("fields", FieldVal::Str(v)) => self.fields = Some(*v),
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
