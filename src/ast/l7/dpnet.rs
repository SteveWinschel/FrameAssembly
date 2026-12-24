//! Microsoft DirectPlay 8 Protocol (`dpnet`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft DirectPlay 8 Networking Protocol (UDP 6073). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Microsoft DirectPlay 8 Protocol (`dpnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DpnetSpec {
    /// DirectPlay 8 lead/control byte (`lead`, range/enum: `0..255`).
    pub lead: Option<u8>,
    /// DPlay8 command byte (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Message type selector (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Packet flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Frame sequence number (`seqno`, range/enum: `0..255`).
    pub seqno: Option<u8>,
    /// Next receive sequence (`nrseq`, range/enum: `0..255`).
    pub nrseq: Option<u8>,
    /// Application GUID (`appguid`, range/enum: `16B`).
    pub appguid: Option<Vec<u8>>,
    /// DirectPlay 8 payload (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> DpnetSpec {
    /// Applies a single parsed `dpnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("lead", FieldVal::U64(v)) => {
                self.lead = Some(u8::try_from(*v).map_err(|_| "lead out of range")?);
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("nrseq", FieldVal::U64(v)) => {
                self.nrseq = Some(u8::try_from(*v).map_err(|_| "nrseq out of range")?);
            }
            ("appguid", FieldVal::Bytes(v)) => self.appguid = Some(v.clone()),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
