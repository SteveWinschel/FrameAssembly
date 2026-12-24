//! RakNet / Minecraft Bedrock UDP Protocol (`raknet`) Abstract Syntax Tree definitions.
//!
//! Standard: RakNet / Minecraft Bedrock Edition UDP Protocol (UDP 19132). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RakNet / Minecraft Bedrock UDP Protocol (`raknet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RaknetSpec<'a> {
    /// RakNet message ID (0x01=UnconnectedPing, 0x05=OpenConnReq1, 0x06=OpenConnReply1, 0x07=OpenConnReq2, 0x1c=UnconnectedPong) (`msgid`, range/enum: `0x01..0x8f`).
    pub msgid: Option<u8>,
    /// Client/server timestamp (ms) (`timestamp`, range/enum: `0..18446744073709551615`).
    pub timestamp: Option<u64>,
    /// Offline Message Data ID magic (`magic`, range/enum: `16-byte hex`).
    pub magic: Option<Vec<u8>>,
    /// 64-bit client/server GUID (`clientguid`, range/enum: `0..18446744073709551615`).
    pub clientguid: Option<u64>,
    /// RakNet protocol version (OpenConnReq1) (`protover`, range/enum: `1..255`).
    pub protover: Option<u8>,
    /// Negotiated MTU padding size (`mtusize`, range/enum: `400..1500`).
    pub mtusize: Option<u16>,
    /// Set security flag (OpenConnReply1) (`usesec`, range/enum: `bool`).
    pub usesec: bool,
    /// MCPE server MOTD string (UnconnectedPong) (`serverid`, range/enum: `utf8`).
    pub serverid: Option<&'a str>,
    /// Anti-spoof cookie (OpenConnReply1) (`cookie`, range/enum: `0..4294967295`).
    pub cookie: Option<u32>,
    /// Additional encapsulated frame bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> RaknetSpec<'a> {
    /// Applies a single parsed `raknet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u8::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("magic", FieldVal::Bytes(v)) => self.magic = Some(v.clone()),
            ("clientguid", FieldVal::U64(v)) => self.clientguid = Some(*v),
            ("protover", FieldVal::U64(v)) => {
                self.protover = Some(u8::try_from(*v).map_err(|_| "protover out of range")?)
            }
            ("mtusize", FieldVal::U64(v)) => {
                self.mtusize = Some(u16::try_from(*v).map_err(|_| "mtusize out of range")?)
            }
            ("usesec", FieldVal::Flag) => self.usesec = true,
            ("serverid", FieldVal::Str(v)) => self.serverid = Some(*v),
            ("cookie", FieldVal::U64(v)) => {
                self.cookie = Some(u32::try_from(*v).map_err(|_| "cookie out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
