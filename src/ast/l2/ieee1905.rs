//! IEEE 1905.1a Hybrid Home Networking (`ieee1905`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 1905.1-2013 / Wi-Fi EasyMesh. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 1905.1a Hybrid Home Networking (`ieee1905`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ieee1905Spec {
    /// 1905.1 message version (0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Reserved header byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// CMDU Message Type (0=TopoDiscovery, 2=TopoQuery, 3=TopoResp, ...) (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// Message ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Fragment ID (`fragid`, range/enum: `0..255`).
    pub fragid: Option<u8>,
    /// Last Fragment indicator bit (0x80) (`lastfrag`, range/enum: `bool`).
    pub lastfrag: Option<bool>,
    /// Relay indicator bit (0x40) (`relayed`, range/enum: `bool`).
    pub relayed: Option<bool>,
    /// Optional AL MAC TLV (type 1) (`almac`, range/enum: `MAC`).
    pub almac: Option<[u8; 6]>,
    /// Optional MAC Address TLV (type 2) (`macaddr`, range/enum: `MAC`).
    pub macaddr: Option<[u8; 6]>,
    /// Shorthand for msgtype=0x0000 (`discovery`, range/enum: `bool`).
    pub discovery: Option<bool>,
    /// Shorthand for msgtype=0x0002 (`query`, range/enum: `bool`).
    pub query: Option<bool>,
    /// Optional Vendor Specific TLV OUI (type 11) (`vendoroui`, range/enum: `3 bytes`).
    pub vendoroui: Option<Vec<u8>>,
}

impl<'a> Ieee1905Spec {
    /// Applies a single parsed `ieee1905` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("fragid", FieldVal::U64(v)) => {
                self.fragid = Some(u8::try_from(*v).map_err(|_| "fragid out of range")?)
            }
            ("lastfrag", FieldVal::Bool(v)) => self.lastfrag = Some(*v),
            ("lastfrag", FieldVal::Flag) => self.lastfrag = Some(true),
            ("relayed", FieldVal::Bool(v)) => self.relayed = Some(*v),
            ("relayed", FieldVal::Flag) => self.relayed = Some(true),
            ("almac", FieldVal::Mac(v)) => self.almac = Some(*v),
            ("macaddr", FieldVal::Mac(v)) => self.macaddr = Some(*v),
            ("discovery", FieldVal::Bool(v)) => self.discovery = Some(*v),
            ("discovery", FieldVal::Flag) => self.discovery = Some(true),
            ("query", FieldVal::Bool(v)) => self.query = Some(*v),
            ("query", FieldVal::Flag) => self.query = Some(true),
            ("vendoroui", FieldVal::Bytes(v)) => self.vendoroui = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
