//! Apache JServ Protocol v1.3 (`ajp13`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Tomcat AJP/1.3 Wire Protocol (TCP 8009). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache JServ Protocol v1.3 (`ajp13`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ajp13Spec<'a> {
    /// Server-to-container 0x1234 or reply 0x4142 (`magic`, range/enum: `0x1234|0x4142`).
    pub magic: Option<u16>,
    /// Payload length (`length`, range/enum: `1..8192`).
    pub length: Option<u16>,
    /// Packet type (2=FORWARD_REQUEST, 10=CPING) (`code`, range/enum: `1..10`).
    pub code: Option<u8>,
    /// HTTP method code (2=GET, 4=POST) (`method`, range/enum: `1..27`).
    pub method: Option<u8>,
    /// HTTP protocol string (`httpver`, range/enum: `0..16B`).
    pub httpver: Option<&'a str>,
    /// Request URI (`uri`, range/enum: `0..512B`).
    pub uri: Option<&'a str>,
    /// Client remote address string (`remoteaddr`, range/enum: `0..64B`).
    pub remoteaddr: Option<&'a str>,
    /// Client hostname (`remotehost`, range/enum: `0..128B`).
    pub remotehost: Option<&'a str>,
    /// Server hostname (`servername`, range/enum: `0..128B`).
    pub servername: Option<&'a str>,
    /// Server port (`serverport`, range/enum: `1..65535`).
    pub serverport: Option<u16>,
    /// TLS termination flag (`isssl`, range/enum: `bool`).
    pub isssl: Option<bool>,
    /// Request header count (`hdrcount`, range/enum: `0..64`).
    pub hdrcount: Option<u16>,
}

impl<'a> Ajp13Spec<'a> {
    /// Applies a single parsed `ajp13` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("method", FieldVal::U64(v)) => {
                self.method = Some(u8::try_from(*v).map_err(|_| "method out of range")?);
            }
            ("httpver", FieldVal::Str(v)) => self.httpver = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("remoteaddr", FieldVal::Str(v)) => self.remoteaddr = Some(*v),
            ("remotehost", FieldVal::Str(v)) => self.remotehost = Some(*v),
            ("servername", FieldVal::Str(v)) => self.servername = Some(*v),
            ("serverport", FieldVal::U64(v)) => {
                self.serverport = Some(u16::try_from(*v).map_err(|_| "serverport out of range")?);
            }
            ("isssl", FieldVal::Bool(v)) => self.isssl = Some(*v),
            ("isssl", FieldVal::Flag) => self.isssl = Some(true),
            ("hdrcount", FieldVal::U64(v)) => {
                self.hdrcount = Some(u16::try_from(*v).map_err(|_| "hdrcount out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
