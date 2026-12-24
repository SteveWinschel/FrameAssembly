//! AX/4000 Test Block (`ax4000ip`) Abstract Syntax Tree definitions.
//!
//! Standard: Spirent AX/4000 Test Block (Wireshark epan/dissectors/packet-ax4000.c, IP 173 / UDP+TCP 3357). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// AX/4000 Test Block (`ax4000ip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ax4000ipSpec {
    /// Chassis identifier (`chass`, range/enum: `0..255`).
    pub chass: Option<u8>,
    /// Test port identifier (`portnum`, range/enum: `0..255`).
    pub portnum: Option<u8>,
    /// Stream index (`index`, range/enum: `0..65535`).
    pub index: Option<u16>,
    /// Test block sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Hardware timestamp tick (`tstmp`, range/enum: `0..4294967295`).
    pub tstmp: Option<u32>,
}

impl<'a> Ax4000ipSpec {
    /// Applies a single parsed `ax4000ip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("chass", FieldVal::U64(v)) => {
                self.chass = Some(u8::try_from(*v).map_err(|_| "chass out of range")?);
            }
            ("portnum", FieldVal::U64(v)) => {
                self.portnum = Some(u8::try_from(*v).map_err(|_| "portnum out of range")?);
            }
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u16::try_from(*v).map_err(|_| "index out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("tstmp", FieldVal::U64(v)) => {
                self.tstmp = Some(u32::try_from(*v).map_err(|_| "tstmp out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
