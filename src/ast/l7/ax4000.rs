//! Spirent AX/4000 Test Block (`ax4000`) Abstract Syntax Tree definitions.
//!
//! Standard: Spirent AX/4000 Broadband Test Block (UDP/TCP 3357). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Spirent AX/4000 Test Block (`ax4000`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ax4000Spec {
    /// Test port index (`portid`, range/enum: `0..255`).
    pub portid: Option<u8>,
    /// Test chassis number (`chassis`, range/enum: `0..255`).
    pub chassis: Option<u8>,
    /// Fill pattern byte (`fill`, range/enum: `0..255`).
    pub fill: Option<u8>,
    /// Stream index (`index`, range/enum: `0..255`).
    pub index: Option<u8>,
    /// Test generator timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Test block sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// AX/4000 trailer CRC (`crc`, range/enum: `0..4294967295`).
    pub crc: Option<u32>,
}

impl<'a> Ax4000Spec {
    /// Applies a single parsed `ax4000` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("portid", FieldVal::U64(v)) => {
                self.portid = Some(u8::try_from(*v).map_err(|_| "portid out of range")?);
            }
            ("chassis", FieldVal::U64(v)) => {
                self.chassis = Some(u8::try_from(*v).map_err(|_| "chassis out of range")?);
            }
            ("fill", FieldVal::U64(v)) => {
                self.fill = Some(u8::try_from(*v).map_err(|_| "fill out of range")?);
            }
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u8::try_from(*v).map_err(|_| "index out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("crc", FieldVal::U64(v)) => {
                self.crc = Some(u32::try_from(*v).map_err(|_| "crc out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
