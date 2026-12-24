//! ClickHouse Native TCP Protocol (`clickhouse`) Abstract Syntax Tree definitions.
//!
//! Standard: ClickHouse Native Protocol Docs (<https://clickhouse.com/docs/en/native-protocol/basics>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ClickHouse Native TCP Protocol (`clickhouse`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClickhouseSpec<'a> {
    /// Client packet code (0=Hello, 1=Query, 4=Ping) (`pktcode`, range/enum: `0..=11`).
    pub pktcode: Option<u8>,
    /// Client name string (`clientname`, range/enum: `1..128 bytes`).
    pub clientname: Option<&'a str>,
    /// Client version major (`vermajor`, range/enum: `1..=100`).
    pub vermajor: Option<u8>,
    /// Client version minor (`verminor`, range/enum: `0..=100`).
    pub verminor: Option<u8>,
    /// TCP protocol revision (varuint) (`revision`, range/enum: `0..2^32-1`).
    pub revision: Option<u32>,
    /// Target database (`database`, range/enum: `1..128 bytes`).
    pub database: Option<&'a str>,
    /// Username (`user`, range/enum: `1..128 bytes`).
    pub user: Option<&'a str>,
    /// Password (`password`, range/enum: `0..256 bytes`).
    pub password: Option<&'a str>,
    /// SQL text (for pktcode=1 Query) (`sql`, range/enum: `UTF-8`).
    pub sql: Option<&'a str>,
}

impl<'a> ClickhouseSpec<'a> {
    /// Applies a single parsed `clickhouse` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pktcode", FieldVal::U64(v)) => {
                self.pktcode = Some(u8::try_from(*v).map_err(|_| "pktcode out of range")?);
            }
            ("clientname", FieldVal::Str(v)) => self.clientname = Some(*v),
            ("vermajor", FieldVal::U64(v)) => {
                self.vermajor = Some(u8::try_from(*v).map_err(|_| "vermajor out of range")?);
            }
            ("verminor", FieldVal::U64(v)) => {
                self.verminor = Some(u8::try_from(*v).map_err(|_| "verminor out of range")?);
            }
            ("revision", FieldVal::U64(v)) => {
                self.revision = Some(u32::try_from(*v).map_err(|_| "revision out of range")?);
            }
            ("database", FieldVal::Str(v)) => self.database = Some(*v),
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("sql", FieldVal::Str(v)) => self.sql = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
