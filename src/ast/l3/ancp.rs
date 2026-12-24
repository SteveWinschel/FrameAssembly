//! Access Node Control Protocol (ANCP) (`ancp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6320. Layer: `L3` (`L3Tcp`).

use crate::ast::field_bag::FieldVal;

/// Access Node Control Protocol (ANCP) (`ancp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AncpSpec {
    /// ANCP/GSMPv3 version (0x32 = 50) (`version`, range/enum: `50..50`).
    pub version: Option<u8>,
    /// Message type (10=Adjacency, 80=PortUp, 81=PortDown, 90=PortMgmt) (`msgtype`, range/enum: `1..255`).
    pub msgtype: Option<u8>,
    /// Shorthand for Adjacency (10) (`adjacency`, range/enum: `bool`).
    pub adjacency: Option<bool>,
    /// Shorthand for Port Up (80) (`portup`, range/enum: `bool`).
    pub portup: Option<bool>,
    /// Shorthand for Port Down (81) (`portdown`, range/enum: `bool`).
    pub portdown: Option<bool>,
    /// Timer/Result/Code word (`timer`, range/enum: `0..65535`).
    pub timer: Option<u16>,
    /// Message length (`length`, range/enum: `4..65535`).
    pub length: Option<u16>,
    /// Partition ID (`partitionid`, range/enum: `0..255`).
    pub partitionid: Option<u8>,
    /// 24-bit Transaction ID (`transid`, range/enum: `0..16777215`).
    pub transid: Option<u32>,
    /// Adjacency Sender Name (6B) (`sendername`, range/enum: `MAC`).
    pub sendername: Option<[u8; 6]>,
    /// Adjacency Receiver Name (6B) (`receivername`, range/enum: `MAC`).
    pub receivername: Option<[u8; 6]>,
    /// Sender Port identifier (`senderport`, range/enum: `0..4294967295`).
    pub senderport: Option<u32>,
}

impl<'a> AncpSpec {
    /// Applies a single parsed `ancp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("adjacency", FieldVal::Bool(v)) => self.adjacency = Some(*v),
            ("adjacency", FieldVal::Flag) => self.adjacency = Some(true),
            ("portup", FieldVal::Bool(v)) => self.portup = Some(*v),
            ("portup", FieldVal::Flag) => self.portup = Some(true),
            ("portdown", FieldVal::Bool(v)) => self.portdown = Some(*v),
            ("portdown", FieldVal::Flag) => self.portdown = Some(true),
            ("timer", FieldVal::U64(v)) => {
                self.timer = Some(u16::try_from(*v).map_err(|_| "timer out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("partitionid", FieldVal::U64(v)) => {
                self.partitionid = Some(u8::try_from(*v).map_err(|_| "partitionid out of range")?)
            }
            ("transid", FieldVal::U64(v)) => {
                self.transid = Some(u32::try_from(*v).map_err(|_| "transid out of range")?)
            }
            ("sendername", FieldVal::Mac(v)) => self.sendername = Some(*v),
            ("receivername", FieldVal::Mac(v)) => self.receivername = Some(*v),
            ("senderport", FieldVal::U64(v)) => {
                self.senderport = Some(u32::try_from(*v).map_err(|_| "senderport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
