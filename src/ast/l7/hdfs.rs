//! Apache Hadoop HDFS RPC (`hdfs`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache Hadoop HDFS RPC (`hdfs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HdfsSpec<'a> {
    /// Hadoop RPC protocol version (`version`, range/enum: `1..9`).
    pub version: Option<u8>,
    /// Authentication method byte (`authtype`, range/enum: `0..255`).
    pub authtype: Option<u8>,
    /// RPC call sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// HDFS RPC method name (`method`, range/enum: `0..128 bytes`).
    pub method: Option<&'a str>,
    /// HDFS path/filename (`filename`, range/enum: `0..255 bytes`).
    pub filename: Option<&'a str>,
    /// File owner name (`owner`, range/enum: `0..64 bytes`).
    pub owner: Option<&'a str>,
    /// File group name (`group`, range/enum: `0..64 bytes`).
    pub group: Option<&'a str>,
    /// Block size in bytes (`blocksize`, range/enum: `0..18446744073709551615`).
    pub blocksize: Option<u64>,
    /// Block replication factor (`replication`, range/enum: `0..65535`).
    pub replication: Option<u16>,
    /// Datanode hostname (`hostname`, range/enum: `0..128 bytes`).
    pub hostname: Option<&'a str>,
}

impl<'a> HdfsSpec<'a> {
    /// Applies a single parsed `hdfs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("authtype", FieldVal::U64(v)) => {
                self.authtype = Some(u8::try_from(*v).map_err(|_| "authtype out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("filename", FieldVal::Str(v)) => self.filename = Some(*v),
            ("owner", FieldVal::Str(v)) => self.owner = Some(*v),
            ("group", FieldVal::Str(v)) => self.group = Some(*v),
            ("blocksize", FieldVal::U64(v)) => self.blocksize = Some(*v),
            ("replication", FieldVal::U64(v)) => {
                self.replication = Some(u16::try_from(*v).map_err(|_| "replication out of range")?);
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
