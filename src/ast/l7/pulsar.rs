//! Apache Pulsar Binary Protocol (`pulsar`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Pulsar Binary Protocol Spec (<https://pulsar.apache.org/docs/developing-binary-protocol/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache Pulsar Binary Protocol (`pulsar`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PulsarSpec<'a> {
    /// Total frame size excluding this 4B field (`totalsize`, range/enum: `4..2^32-1`).
    pub totalsize: Option<u32>,
    /// Serialized BaseCommand protobuf length (`cmdsize`, range/enum: `0..2^32-1`).
    pub cmdsize: Option<u32>,
    /// BaseCommand type enum (2=CONNECT, 3=CONNECTED, 9=SEND, 16=PING) (`cmdtype`, range/enum: `2..=64`).
    pub cmdtype: Option<u8>,
    /// Pulsar protocol_version (`protoversion`, range/enum: `1..=25`).
    pub protoversion: Option<u32>,
    /// Client version string (`clientver`, range/enum: `ASCII`).
    pub clientver: Option<&'a str>,
    /// Topic URI (`topic`, range/enum: `ASCII`).
    pub topic: Option<&'a str>,
    /// Request ID (`reqid`, range/enum: `0..2^64-1`).
    pub reqid: Option<u64>,
    /// Producer sequence ID (`seqid`, range/enum: `0..2^64-1`).
    pub seqid: Option<u64>,
    /// BaseCommand protobuf bytes (`cmdpb`, range/enum: `0..4096 bytes`).
    pub cmdpb: Option<Vec<u8>>,
    /// Optional payload + magic/CRC32c (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> PulsarSpec<'a> {
    /// Applies a single parsed `pulsar` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("totalsize", FieldVal::U64(v)) => {
                self.totalsize = Some(u32::try_from(*v).map_err(|_| "totalsize out of range")?);
            }
            ("cmdsize", FieldVal::U64(v)) => {
                self.cmdsize = Some(u32::try_from(*v).map_err(|_| "cmdsize out of range")?);
            }
            ("cmdtype", FieldVal::U64(v)) => {
                self.cmdtype = Some(u8::try_from(*v).map_err(|_| "cmdtype out of range")?);
            }
            ("protoversion", FieldVal::U64(v)) => {
                self.protoversion =
                    Some(u32::try_from(*v).map_err(|_| "protoversion out of range")?);
            }
            ("clientver", FieldVal::Str(v)) => self.clientver = Some(*v),
            ("topic", FieldVal::Str(v)) => self.topic = Some(*v),
            ("reqid", FieldVal::U64(v)) => self.reqid = Some(*v),
            ("seqid", FieldVal::U64(v)) => self.seqid = Some(*v),
            ("cmdpb", FieldVal::Bytes(v)) => self.cmdpb = Some(v.clone()),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
