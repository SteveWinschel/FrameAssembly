//! Apache Solr HTTP Query/Update API (`solr`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Solr Reference Guide (<https://solr.apache.org/guide/solr/latest/query-guide/common-query-parameters.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache Solr HTTP Query/Update API (`solr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SolrSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// Solr core/collection name (`core`, range/enum: `ASCII`).
    pub core: Option<&'a str>,
    /// Request handler (`handler`, range/enum: `select|update|admin/ping`).
    pub handler: Option<&'a str>,
    /// q parameter (`query`, range/enum: `UTF-8`).
    pub query: Option<&'a str>,
    /// rows parameter (`rows`, range/enum: `0..2^32-1`).
    pub rows: Option<u32>,
    /// start offset (`start`, range/enum: `0..2^32-1`).
    pub start: Option<u32>,
    /// Response writer format (`wt`, range/enum: `json|xml|csv`).
    pub wt: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> SolrSpec<'a> {
    /// Applies a single parsed `solr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("core", FieldVal::Str(v)) => self.core = Some(*v),
            ("handler", FieldVal::Str(v)) => self.handler = Some(*v),
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("rows", FieldVal::U64(v)) => {
                self.rows = Some(u32::try_from(*v).map_err(|_| "rows out of range")?);
            }
            ("start", FieldVal::U64(v)) => {
                self.start = Some(u32::try_from(*v).map_err(|_| "start out of range")?);
            }
            ("wt", FieldVal::Str(v)) => self.wt = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
