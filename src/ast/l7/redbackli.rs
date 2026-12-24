//! Redback Lawful Intercept (`redbackli`) Abstract Syntax Tree definitions.
//!
//! Standard: Redback/Ericsson SmartEdge Lawful Intercept AVP header (Wireshark packet-redbackli.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Redback Lawful Intercept (`redbackli`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RedbackliSpec {
    /// Redback LI AVP type (`avptype`, range/enum: `0..255`).
    pub avptype: Option<u8>,
    /// AVP length (`avplen`, range/enum: `0..255`).
    pub avplen: Option<u8>,
    /// LI sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Lawful Intercept ID (`liid`, range/enum: `0..4294967295`).
    pub liid: Option<u32>,
    /// Session identifier (`sessid`, range/enum: `0..4294967295`).
    pub sessid: Option<u32>,
    /// Traffic direction (`dir`, range/enum: `0..2`).
    pub dir: Option<u8>,
    /// Intercepted IP frame (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RedbackliSpec {
    /// Applies a single parsed `redbackli` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("avptype", FieldVal::U64(v)) => {
                self.avptype = Some(u8::try_from(*v).map_err(|_| "avptype out of range")?);
            }
            ("avplen", FieldVal::U64(v)) => {
                self.avplen = Some(u8::try_from(*v).map_err(|_| "avplen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("liid", FieldVal::U64(v)) => {
                self.liid = Some(u32::try_from(*v).map_err(|_| "liid out of range")?);
            }
            ("sessid", FieldVal::U64(v)) => {
                self.sessid = Some(u32::try_from(*v).map_err(|_| "sessid out of range")?);
            }
            ("dir", FieldVal::U64(v)) => {
                self.dir = Some(u8::try_from(*v).map_err(|_| "dir out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
