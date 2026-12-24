//! H.248 / MEGACO Binary BER Encoding (`h248`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T H.248.1 Binary. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// H.248 / MEGACO Binary BER Encoding (`h248`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H248Spec<'a> {
    /// H.248 Message version (`version`, range/enum: `0..99`).
    pub version: Option<u8>,
    /// mId IPv4Address (`midip`, range/enum: `IPv4`).
    pub midip: Option<IpAddr>,
    /// mId IP4Address portNumber (`midport`, range/enum: `0..65535`).
    pub midport: Option<u16>,
    /// Transaction ID (`txid`, range/enum: `0..4294967295`).
    pub txid: Option<u32>,
    /// Context ID (0=NULL, 0xFFFFFFFF=ALL) (`ctxid`, range/enum: `0..4294967295`).
    pub ctxid: Option<u32>,
    /// Encode TransactionRequest (`txreq`, range/enum: `bool`).
    pub txreq: bool,
    /// Encode TransactionReply (`txreply`, range/enum: `bool`).
    pub txreply: bool,
    /// Encode TransactionPending (`txpending`, range/enum: `bool`).
    pub txpending: bool,
    /// Encode TransactionResponseAck (`txack`, range/enum: `bool`).
    pub txack: bool,
    /// Optional ErrorDescriptor code (`errcode`, range/enum: `0..65535`).
    pub errcode: Option<u16>,
    /// Optional ErrorDescriptor text (`errtext`, range/enum: `IA5String`).
    pub errtext: Option<&'a str>,
    /// Optional TerminationID octet string (`termid`, range/enum: `ASCII`).
    pub termid: Option<&'a str>,
}

impl<'a> H248Spec<'a> {
    /// Applies a single parsed `h248` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("midip", FieldVal::Ip(v)) => self.midip = Some(*v),
            ("midport", FieldVal::U64(v)) => {
                self.midport = Some(u16::try_from(*v).map_err(|_| "midport out of range")?)
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u32::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("ctxid", FieldVal::U64(v)) => {
                self.ctxid = Some(u32::try_from(*v).map_err(|_| "ctxid out of range")?)
            }
            ("txreq", FieldVal::Flag) => self.txreq = true,
            ("txreply", FieldVal::Flag) => self.txreply = true,
            ("txpending", FieldVal::Flag) => self.txpending = true,
            ("txack", FieldVal::Flag) => self.txack = true,
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u16::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("errtext", FieldVal::Str(v)) => self.errtext = Some(*v),
            ("termid", FieldVal::Str(v)) => self.termid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
