//! Neo4j Bolt Graph Database Protocol (`bolt`) Abstract Syntax Tree definitions.
//!
//! Standard: Neo4j Bolt Protocol v5 Spec (<https://neo4j.com/docs/bolt/current/bolt/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Neo4j Bolt Graph Database Protocol (`bolt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoltSpec<'a> {
    /// Bolt handshake magic (`magic`, range/enum: `0x6060B017..=0x6060B017`).
    pub magic: Option<u32>,
    /// Preferred Bolt version range 1 (5.4) (`ver1`, range/enum: `0..2^32-1`).
    pub ver1: Option<u32>,
    /// Proposed Bolt version 2 (`ver2`, range/enum: `0..2^32-1`).
    pub ver2: Option<u32>,
    /// Proposed Bolt version 3 (`ver3`, range/enum: `0..2^32-1`).
    pub ver3: Option<u32>,
    /// Proposed Bolt version 4 (`ver4`, range/enum: `0..2^32-1`).
    pub ver4: Option<u32>,
    /// PackStream structure tag (0x01=HELLO, 0x10=RUN) (`sigbyte`, range/enum: `0..=255`).
    pub sigbyte: Option<u8>,
    /// Optional Cypher query metadata (`cypher`, range/enum: `UTF-8`).
    pub cypher: Option<&'a str>,
    /// Optional user_agent (`useragent`, range/enum: `UTF-8`).
    pub useragent: Option<&'a str>,
}

impl<'a> BoltSpec<'a> {
    /// Applies a single parsed `bolt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("ver1", FieldVal::U64(v)) => {
                self.ver1 = Some(u32::try_from(*v).map_err(|_| "ver1 out of range")?);
            }
            ("ver2", FieldVal::U64(v)) => {
                self.ver2 = Some(u32::try_from(*v).map_err(|_| "ver2 out of range")?);
            }
            ("ver3", FieldVal::U64(v)) => {
                self.ver3 = Some(u32::try_from(*v).map_err(|_| "ver3 out of range")?);
            }
            ("ver4", FieldVal::U64(v)) => {
                self.ver4 = Some(u32::try_from(*v).map_err(|_| "ver4 out of range")?);
            }
            ("sigbyte", FieldVal::U64(v)) => {
                self.sigbyte = Some(u8::try_from(*v).map_err(|_| "sigbyte out of range")?);
            }
            ("cypher", FieldVal::Str(v)) => self.cypher = Some(*v),
            ("useragent", FieldVal::Str(v)) => self.useragent = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
