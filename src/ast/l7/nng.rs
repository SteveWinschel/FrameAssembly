//! NNG / nanomsg Scalability Protocols (SP) (`nng`) Abstract Syntax Tree definitions.
//!
//! Standard: nanomsg SP TCP Transport RFC (<https://raw.githubusercontent.com/nanomsg/nanomsg/master/rfc/sp-tcp-mapping-01.txt>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NNG / nanomsg Scalability Protocols (SP) (`nng`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NngSpec {
    /// SP TCP handshake magic '\x00SP\x00' (`spmagic`, range/enum: `4 bytes`).
    pub spmagic: Option<Vec<u8>>,
    /// SP protocol ID (0x0030=REQ, 0x0031=REP, 0x0020=PUB, 0x0021=SUB) (`spproto`, range/enum: `0x0010..=0x0071`).
    pub spproto: Option<u16>,
    /// Reserved zero bytes (`spreserved`, range/enum: `0..=65535`).
    pub spreserved: Option<u16>,
    /// 64-bit BE message size (for data frames) (`msglen`, range/enum: `0..2^64-1`).
    pub msglen: Option<u64>,
    /// SP message payload (`msgdata`, range/enum: `0..8192 bytes`).
    pub msgdata: Option<Vec<u8>>,
}

impl<'a> NngSpec {
    /// Applies a single parsed `nng` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("spmagic", FieldVal::Bytes(v)) => self.spmagic = Some(v.clone()),
            ("spproto", FieldVal::U64(v)) => {
                self.spproto = Some(u16::try_from(*v).map_err(|_| "spproto out of range")?);
            }
            ("spreserved", FieldVal::U64(v)) => {
                self.spreserved = Some(u16::try_from(*v).map_err(|_| "spreserved out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => self.msglen = Some(*v),
            ("msgdata", FieldVal::Bytes(v)) => self.msgdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
