//! Kontiki Delivery Protocol (`kdp`) Abstract Syntax Tree definitions.
//!
//! Standard: Kontiki KDP. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Kontiki Delivery Protocol (`kdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KdpSpec<'a> {
    /// KDP header version byte (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// XML body string (`xmlbody`, range/enum: `XML/UTF-8`).
    pub xmlbody: Option<&'a str>,
    /// Flag indicating encrypted KDP packet (`encrypted`, range/enum: `bool`).
    pub encrypted: bool,
    /// Optional flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Fragment number (`frag`, range/enum: `0..65535`).
    pub frag: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Acknowledgement number (`acknum2`, range/enum: `0..4294967295`).
    pub acknum2: Option<u32>,
    /// Raw payload override (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
    /// Optional channel attribute in XML (`channelid`, range/enum: `ASCII`).
    pub channelid: Option<&'a str>,
    /// Optional node ID attribute in XML (`nodeid`, range/enum: `ASCII`).
    pub nodeid: Option<&'a str>,
}

impl<'a> KdpSpec<'a> {
    /// Applies a single parsed `kdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("xmlbody", FieldVal::Str(v)) => self.xmlbody = Some(*v),
            ("encrypted", FieldVal::Flag) => self.encrypted = true,
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("frag", FieldVal::U64(v)) => {
                self.frag = Some(u16::try_from(*v).map_err(|_| "frag out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("acknum2", FieldVal::U64(v)) => {
                self.acknum2 = Some(u32::try_from(*v).map_err(|_| "acknum2 out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            ("channelid", FieldVal::Str(v)) => self.channelid = Some(*v),
            ("nodeid", FieldVal::Str(v)) => self.nodeid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
