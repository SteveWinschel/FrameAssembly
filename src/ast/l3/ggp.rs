//! Gateway-to-Gateway Protocol (`ggp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 823 (IANA 3). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Gateway-to-Gateway Protocol (`ggp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GgpSpec {
    /// GGP message type (1=NeedUpdate, 2=RoutingUpdate, 4=Ack, 8=Echo, 9=EchoReply) (`mtype`, range/enum: `0..255`).
    pub mtype: Option<u8>,
    /// GGP message code/sequence (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
    /// Update sequence number or echo identifier (`updateseq`, range/enum: `0..65535`).
    pub updateseq: Option<u16>,
    /// Message payload (routing update tuples or echo data) (`ggpdata`, range/enum: `bytes`).
    pub ggpdata: Option<Vec<u8>>,
}

impl<'a> GgpSpec {
    /// Applies a single parsed `ggp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("updateseq", FieldVal::U64(v)) => {
                self.updateseq = Some(u16::try_from(*v).map_err(|_| "updateseq out of range")?);
            }
            ("ggpdata", FieldVal::Bytes(v)) => self.ggpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
