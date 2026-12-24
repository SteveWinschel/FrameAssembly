//! Lightweight Access Point Protocol (`lwapp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5412. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Lightweight Access Point Protocol (`lwapp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LwappSpec {
    /// Set C-bit=1 (control message, port 12223) (`control`, range/enum: `bool`).
    pub control: bool,
    /// Set C-bit=0 (encapsulated data, port 12222) (`dataplane`, range/enum: `bool`).
    pub dataplane: bool,
    /// 6-byte AP Identity prefix (`apid`, range/enum: `MAC`).
    pub apid: Option<[u8; 6]>,
    /// 2-bit LWAPP version (`version`, range/enum: `0..3`).
    pub version: Option<u8>,
    /// 3-bit Radio/Slot ID (`rid`, range/enum: `0..7`).
    pub rid: Option<u8>,
    /// F fragment flag (`fragbit`, range/enum: `bool`).
    pub fragbit: bool,
    /// L last-fragment flag (`lastfrag`, range/enum: `bool`).
    pub lastfrag: bool,
    /// Fragment ID byte (`fragid`, range/enum: `0..255`).
    pub fragid: Option<u8>,
    /// LWAPP control message type (1=DiscoveryReq) (`msgtype`, range/enum: `1..255`).
    pub msgtype: Option<u8>,
    /// Control message sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// Optional LWAPP message elements (TLVs) (`elems`, range/enum: `hex bytes`).
    pub elems: Option<Vec<u8>>,
}

impl<'a> LwappSpec {
    /// Applies a single parsed `lwapp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("control", FieldVal::Flag) => self.control = true,
            ("dataplane", FieldVal::Flag) => self.dataplane = true,
            ("apid", FieldVal::Mac(v)) => self.apid = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("rid", FieldVal::U64(v)) => {
                self.rid = Some(u8::try_from(*v).map_err(|_| "rid out of range")?)
            }
            ("fragbit", FieldVal::Flag) => self.fragbit = true,
            ("lastfrag", FieldVal::Flag) => self.lastfrag = true,
            ("fragid", FieldVal::U64(v)) => {
                self.fragid = Some(u8::try_from(*v).map_err(|_| "fragid out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("elems", FieldVal::Bytes(v)) => self.elems = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
