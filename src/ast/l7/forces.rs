//! IETF ForCES Protocol (`forces`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5810 Forwarding and Control Element Separation. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IETF ForCES Protocol (`forces`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForcesSpec {
    /// ForCES version (high nibble) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// 1=ASSOC_SETUP, 6=CONFIG, 7=QUERY, 15=HEARTBEAT (`msgtype`, range/enum: `1..16`).
    pub msgtype: Option<u8>,
    /// Length in 32-bit words (`lenwords`, range/enum: `6..16383`).
    pub lenwords: Option<u16>,
    /// Source FE/CE ID (`srcid`, range/enum: `0..4294967295`).
    pub srcid: Option<u32>,
    /// Destination FE/CE ID (`dstid`, range/enum: `0..4294967295`).
    pub dstid: Option<u32>,
    /// 64-bit correlator (`correlator`, range/enum: `0..18446744073709551615`).
    pub correlator: Option<u64>,
    /// Common header flags (`flags`, range/enum: `0..4294967295`).
    pub flags: Option<u32>,
    /// First TLV type (`tlvtype`, range/enum: `0..65535`).
    pub tlvtype: Option<u16>,
    /// First TLV byte length (`tlvlen`, range/enum: `4..65535`).
    pub tlvlen: Option<u16>,
    /// Additional ForCES TLVs (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> ForcesSpec {
    /// Applies a single parsed `forces` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("lenwords", FieldVal::U64(v)) => {
                self.lenwords = Some(u16::try_from(*v).map_err(|_| "lenwords out of range")?);
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?);
            }
            ("dstid", FieldVal::U64(v)) => {
                self.dstid = Some(u32::try_from(*v).map_err(|_| "dstid out of range")?);
            }
            ("correlator", FieldVal::U64(v)) => self.correlator = Some(*v),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("tlvtype", FieldVal::U64(v)) => {
                self.tlvtype = Some(u16::try_from(*v).map_err(|_| "tlvtype out of range")?);
            }
            ("tlvlen", FieldVal::U64(v)) => {
                self.tlvlen = Some(u16::try_from(*v).map_err(|_| "tlvlen out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
