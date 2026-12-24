//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Hadoop HDFS DataTransferProtocol (TCP 50010). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache Hadoop HDFS Data Transfer (`hdfsdata`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HdfsdataSpec<'a> {
    /// DataTransferProtocol version (`version`, range/enum: `1..28`).
    pub version: Option<u16>,
    /// Operation opcode (80=WRITE_BLOCK, 81=READ_BLOCK, 82=READ_METADATA) (`cmd`, range/enum: `80..86`).
    pub cmd: Option<u8>,
    /// 64-bit HDFS block ID (`blockid`, range/enum: `0..18446744073709551615`).
    pub blockid: Option<u64>,
    /// Block generation timestamp (`genstamp`, range/enum: `0..18446744073709551615`).
    pub genstamp: Option<u64>,
    /// Start offset inside block (`startoffset`, range/enum: `0..18446744073709551615`).
    pub startoffset: Option<u64>,
    /// Requested byte length (`blocklen`, range/enum: `0..18446744073709551615`).
    pub blocklen: Option<u64>,
    /// Client identifier string (`clientid`, range/enum: `0..64 bytes`).
    pub clientid: Option<&'a str>,
    /// Response status code (`status`, range/enum: `0..65535`).
    pub status: Option<u16>,
    /// Checksum type (0=NULL, 1=CRC32, 2=CRC32C) (`checksumtype`, range/enum: `0..2`).
    pub checksumtype: Option<u8>,
    /// Data chunk size bytes (`chunksize`, range/enum: `0..4294967295`).
    pub chunksize: Option<u32>,
}

impl<'a> HdfsdataSpec<'a> {
    /// Applies a single parsed `hdfsdata` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("blockid", FieldVal::U64(v)) => self.blockid = Some(*v),
            ("genstamp", FieldVal::U64(v)) => self.genstamp = Some(*v),
            ("startoffset", FieldVal::U64(v)) => self.startoffset = Some(*v),
            ("blocklen", FieldVal::U64(v)) => self.blocklen = Some(*v),
            ("clientid", FieldVal::Str(v)) => self.clientid = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("checksumtype", FieldVal::U64(v)) => {
                self.checksumtype =
                    Some(u8::try_from(*v).map_err(|_| "checksumtype out of range")?);
            }
            ("chunksize", FieldVal::U64(v)) => {
                self.chunksize = Some(u32::try_from(*v).map_err(|_| "chunksize out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
