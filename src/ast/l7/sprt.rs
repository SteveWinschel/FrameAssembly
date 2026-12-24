//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation V.150.1 (SPRT). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SprtSpec {
    /// Sub-stream identifier (`ssid`, range/enum: `0..127`).
    pub ssid: Option<u8>,
    /// SPRT payload type (`pt`, range/enum: `0..127`).
    pub pt: Option<u8>,
    /// Transport channel (`tchan`, range/enum: `0..3`).
    pub tchan: Option<u8>,
    /// Sequence number (`seqno`, range/enum: `0..16383`).
    pub seqno: Option<u16>,
    /// Number of acknowledgements (`noa`, range/enum: `0..3`).
    pub noa: Option<u8>,
    /// V.150.1 relay payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SprtSpec {
    /// Applies a single parsed `sprt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ssid", FieldVal::U64(v)) => {
                self.ssid = Some(u8::try_from(*v).map_err(|_| "ssid out of range")?);
            }
            ("pt", FieldVal::U64(v)) => {
                self.pt = Some(u8::try_from(*v).map_err(|_| "pt out of range")?);
            }
            ("tchan", FieldVal::U64(v)) => {
                self.tchan = Some(u8::try_from(*v).map_err(|_| "tchan out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("noa", FieldVal::U64(v)) => {
                self.noa = Some(u8::try_from(*v).map_err(|_| "noa out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
