//! IEEE 802a OUI Extended EtherType (`ieee802a`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 802a-2003 / IEEE 802 OUI Extended EtherType. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802a OUI Extended EtherType (`ieee802a`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ieee802aSpec {
    /// 3-byte Organizationally Unique Identifier (00:00:5E = IANA) (`oui`, range/enum: `3 bytes`).
    pub oui: Option<Vec<u8>>,
    /// 2-byte vendor-defined Protocol ID (`pid`, range/enum: `0..65535`).
    pub pid: Option<u16>,
    /// Payload bytes after 5-byte OUI+PID header (`body`, range/enum: `hex`).
    pub body: Option<Vec<u8>>,
    /// Payload length (`bodylen`, range/enum: `0..1495`).
    pub bodylen: Option<u16>,
    /// Optional metadata tag prefix (`tag`, range/enum: `0..65535`).
    pub tag: Option<u16>,
    /// Optional sequence field (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Optional flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Optional version byte (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Optional priority annotation (`priority`, range/enum: `0..7`).
    pub priority: Option<u8>,
    /// Fill byte when body omitted (`padbyte`, range/enum: `0..255`).
    pub padbyte: Option<u8>,
}

impl<'a> Ieee802aSpec {
    /// Applies a single parsed `ieee802a` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("oui", FieldVal::Bytes(v)) => self.oui = Some(v.clone()),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u16::try_from(*v).map_err(|_| "pid out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            ("bodylen", FieldVal::U64(v)) => {
                self.bodylen = Some(u16::try_from(*v).map_err(|_| "bodylen out of range")?)
            }
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u16::try_from(*v).map_err(|_| "tag out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("padbyte", FieldVal::U64(v)) => {
                self.padbyte = Some(u8::try_from(*v).map_err(|_| "padbyte out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
