//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) Abstract Syntax Tree definitions.
//!
//! Standard: BPA PDCstream Protocol (Wireshark packet-pdc.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PdcSpec {
    /// Length indicator (`li`, range/enum: `0..65535`).
    pub li: Option<u16>,
    /// MPDU code (`mpducode`, range/enum: `0..255`).
    pub mpducode: Option<u8>,
    /// CDT field (`cdt`, range/enum: `0..255`).
    pub cdt: Option<u8>,
    /// State field (`state`, range/enum: `0..255`).
    pub state: Option<u8>,
    /// PDC payload bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PdcSpec {
    /// Applies a single parsed `pdc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("li", FieldVal::U64(v)) => {
                self.li = Some(u16::try_from(*v).map_err(|_| "li out of range")?);
            }
            ("mpducode", FieldVal::U64(v)) => {
                self.mpducode = Some(u8::try_from(*v).map_err(|_| "mpducode out of range")?);
            }
            ("cdt", FieldVal::U64(v)) => {
                self.cdt = Some(u8::try_from(*v).map_err(|_| "cdt out of range")?);
            }
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u8::try_from(*v).map_err(|_| "state out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
