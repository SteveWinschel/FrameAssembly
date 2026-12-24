//! eDonkey2000 / eMule P2P Protocol (`edonkey`) Abstract Syntax Tree definitions.
//!
//! Standard: eDonkey2000 / eMule P2P Wire Protocol (TCP 4661-4663, UDP 4665/4672). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// eDonkey2000 / eMule P2P Protocol (`edonkey`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EdonkeySpec<'a> {
    /// Protocol header byte (0xe3=eDonkey, 0xc5=eMule, 0xd4=compressed) (`edproto`, range/enum: `0xe3|0xc5|0xd4`).
    pub edproto: Option<u8>,
    /// Message opcode (0x01=LOGINREQUEST/HELLO, 0x16=SEARCHREQUEST, 0x4c=HELLOANSWER) (`msgtype`, range/enum: `0x01..0xff`).
    pub msgtype: Option<u8>,
    /// 16-byte MD4 user hash (`userhash`, range/enum: `16-byte hex`).
    pub userhash: Option<Vec<u8>>,
    /// LowID/HighID client identifier (`clientid`, range/enum: `0..4294967295`).
    pub clientid: Option<u32>,
    /// Client listening port (`clientport`, range/enum: `1..65535`).
    pub clientport: Option<u16>,
    /// 16-byte file MD4 hash (`filehash`, range/enum: `16-byte hex`).
    pub filehash: Option<Vec<u8>>,
    /// Client nickname tag (`nick`, range/enum: `utf8`).
    pub nick: Option<&'a str>,
    /// Search query string (`query`, range/enum: `utf8`).
    pub query: Option<&'a str>,
    /// Shared/requested filename tag (`filename`, range/enum: `utf8`).
    pub filename: Option<&'a str>,
    /// Embedded server IPv4 (`serverip`, range/enum: `ipv4`).
    pub serverip: Option<IpAddr>,
    /// Embedded server port (`serverport`, range/enum: `0..65535`).
    pub serverport: Option<u16>,
}

impl<'a> EdonkeySpec<'a> {
    /// Applies a single parsed `edonkey` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("edproto", FieldVal::U64(v)) => {
                self.edproto = Some(u8::try_from(*v).map_err(|_| "edproto out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("userhash", FieldVal::Bytes(v)) => self.userhash = Some(v.clone()),
            ("clientid", FieldVal::U64(v)) => {
                self.clientid = Some(u32::try_from(*v).map_err(|_| "clientid out of range")?)
            }
            ("clientport", FieldVal::U64(v)) => {
                self.clientport = Some(u16::try_from(*v).map_err(|_| "clientport out of range")?)
            }
            ("filehash", FieldVal::Bytes(v)) => self.filehash = Some(v.clone()),
            ("nick", FieldVal::Str(v)) => self.nick = Some(*v),
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("filename", FieldVal::Str(v)) => self.filename = Some(*v),
            ("serverip", FieldVal::Ip(v)) => self.serverip = Some(*v),
            ("serverport", FieldVal::U64(v)) => {
                self.serverport = Some(u16::try_from(*v).map_err(|_| "serverport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
