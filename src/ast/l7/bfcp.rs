//! Binary Floor Control Protocol (`bfcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8855 Binary Floor Control Protocol (UDP/TCP 5070). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Binary Floor Control Protocol (`bfcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BfcpSpec {
    /// BFCP version (1=RFC4582, 2=RFC8855) (`ver`, range/enum: `1..2`).
    pub ver: Option<u8>,
    /// Transaction responder flag (`rbit`, range/enum: `bool`).
    pub rbit: Option<bool>,
    /// Fragmentation flag (`fbit`, range/enum: `bool`).
    pub fbit: Option<bool>,
    /// 1=FloorRequest, 2=FloorRelease, 4=FloorRequestStatus (`primitive`, range/enum: `1..18`).
    pub primitive: Option<u8>,
    /// Payload length in 4-byte words (`pdulen`, range/enum: `0..360`).
    pub pdulen: Option<u16>,
    /// Conference ID (`confid`, range/enum: `0..4294967295`).
    pub confid: Option<u32>,
    /// Transaction ID (`txnid`, range/enum: `0..65535`).
    pub txnid: Option<u16>,
    /// User ID (`userid`, range/enum: `0..65535`).
    pub userid: Option<u16>,
    /// Encoded BFCP attribute TLVs (`attrs`, range/enum: `0..1400B`).
    pub attrs: Option<Vec<u8>>,
}

impl<'a> BfcpSpec {
    /// Applies a single parsed `bfcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("rbit", FieldVal::Bool(v)) => self.rbit = Some(*v),
            ("rbit", FieldVal::Flag) => self.rbit = Some(true),
            ("fbit", FieldVal::Bool(v)) => self.fbit = Some(*v),
            ("fbit", FieldVal::Flag) => self.fbit = Some(true),
            ("primitive", FieldVal::U64(v)) => {
                self.primitive = Some(u8::try_from(*v).map_err(|_| "primitive out of range")?);
            }
            ("pdulen", FieldVal::U64(v)) => {
                self.pdulen = Some(u16::try_from(*v).map_err(|_| "pdulen out of range")?);
            }
            ("confid", FieldVal::U64(v)) => {
                self.confid = Some(u32::try_from(*v).map_err(|_| "confid out of range")?);
            }
            ("txnid", FieldVal::U64(v)) => {
                self.txnid = Some(u16::try_from(*v).map_err(|_| "txnid out of range")?);
            }
            ("userid", FieldVal::U64(v)) => {
                self.userid = Some(u16::try_from(*v).map_err(|_| "userid out of range")?);
            }
            ("attrs", FieldVal::Bytes(v)) => self.attrs = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
