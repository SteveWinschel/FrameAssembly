//! Harman HiQnet Pro-Audio Control (`hiqnet`) Abstract Syntax Tree definitions.
//!
//! Standard: HARMAN HiQnet Protocol. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Harman HiQnet Pro-Audio Control (`hiqnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HiqnetSpec {
    /// Message ID 0x0008 (Hello) (`hello`, range/enum: `bool`).
    pub hello: bool,
    /// Message ID 0x0000 (DiscoInfo) (`discoinfo`, range/enum: `bool`).
    pub discoinfo: bool,
    /// Message ID 0x0004 (RequestAddress) (`reqaddr`, range/enum: `bool`).
    pub reqaddr: bool,
    /// Message ID 0x0100 (MultiParamSet) (`multiparamset`, range/enum: `bool`).
    pub multiparamset: bool,
    /// Message ID 0x0103 (MultiParamGet) (`multiparamget`, range/enum: `bool`).
    pub multiparamget: bool,
    /// HiQnet protocol version (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// 16-bit HiQnet Message ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// 16-bit header flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Hop count (`hops`, range/enum: `0..255`).
    pub hops: Option<u8>,
    /// 16-bit sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Source HiQnet address (`srcaddr`, range/enum: `6 bytes hex`).
    pub srcaddr: Option<Vec<u8>>,
    /// Destination HiQnet address (`dstaddr`, range/enum: `6 bytes hex`).
    pub dstaddr: Option<Vec<u8>>,
    /// Payload bytes (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> HiqnetSpec {
    /// Applies a single parsed `hiqnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hello", FieldVal::Flag) => self.hello = true,
            ("discoinfo", FieldVal::Flag) => self.discoinfo = true,
            ("reqaddr", FieldVal::Flag) => self.reqaddr = true,
            ("multiparamset", FieldVal::Flag) => self.multiparamset = true,
            ("multiparamget", FieldVal::Flag) => self.multiparamget = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("srcaddr", FieldVal::Bytes(v)) => self.srcaddr = Some(v.clone()),
            ("dstaddr", FieldVal::Bytes(v)) => self.dstaddr = Some(v.clone()),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
