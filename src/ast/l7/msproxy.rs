//! Microsoft Proxy Protocol (`msproxy`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft WinSock Proxy Control Protocol (UDP 1745). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Microsoft Proxy Protocol (`msproxy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsproxySpec<'a> {
    /// Client identifier (`clientid`, range/enum: `0..4294967295`).
    pub clientid: Option<u32>,
    /// Protocol version (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// Server identifier (`serverid`, range/enum: `0..4294967295`).
    pub serverid: Option<u32>,
    /// Server acknowledgement counter (`serverack`, range/enum: `0..255`).
    pub serverack: Option<u8>,
    /// Client acknowledgement counter (`clientack`, range/enum: `0..255`).
    pub clientack: Option<u8>,
    /// Sequence number byte (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// WinSock Proxy command opcode (`command`, range/enum: `0..65535`).
    pub command: Option<u16>,
    /// Server IPv4 address (`serveraddr`, range/enum: `IPv4`).
    pub serveraddr: Option<&'a str>,
    /// Server port number (`serverport`, range/enum: `0..65535`).
    pub serverport: Option<u16>,
    /// Bound port number (`bindport`, range/enum: `0..65535`).
    pub bindport: Option<u16>,
}

impl<'a> MsproxySpec<'a> {
    /// Applies a single parsed `msproxy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("clientid", FieldVal::U64(v)) => {
                self.clientid = Some(u32::try_from(*v).map_err(|_| "clientid out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("serverid", FieldVal::U64(v)) => {
                self.serverid = Some(u32::try_from(*v).map_err(|_| "serverid out of range")?);
            }
            ("serverack", FieldVal::U64(v)) => {
                self.serverack = Some(u8::try_from(*v).map_err(|_| "serverack out of range")?);
            }
            ("clientack", FieldVal::U64(v)) => {
                self.clientack = Some(u8::try_from(*v).map_err(|_| "clientack out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u16::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("serveraddr", FieldVal::Str(v)) => self.serveraddr = Some(*v),
            ("serverport", FieldVal::U64(v)) => {
                self.serverport = Some(u16::try_from(*v).map_err(|_| "serverport out of range")?);
            }
            ("bindport", FieldVal::U64(v)) => {
                self.bindport = Some(u16::try_from(*v).map_err(|_| "bindport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
