//! Raw Frame Relay over Ethernet (0x6559) (`rawfr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1701 / ITU-T Q.922 (EtherType 0x6559). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Raw Frame Relay over Ethernet (0x6559) (`rawfr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawfrSpec {
    /// 10-bit Frame Relay DLCI (`dlci`, range/enum: `0..1023`).
    pub dlci: Option<u16>,
    /// Forward Explicit Congestion Notification bit (`fecn`, range/enum: `bool`).
    pub fecn: Option<bool>,
    /// Backward Explicit Congestion Notification bit (`becn`, range/enum: `bool`).
    pub becn: Option<bool>,
    /// NLPID (0xCC=IPv4, 0x8E=IPv6, 0x08=Q.933) (`frnlpid`, range/enum: `0..255`).
    pub frnlpid: Option<u8>,
}

impl<'a> RawfrSpec {
    /// Applies a single parsed `rawfr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dlci", FieldVal::U64(v)) => {
                self.dlci = Some(u16::try_from(*v).map_err(|_| "dlci out of range")?);
            }
            ("fecn", FieldVal::Bool(v)) => self.fecn = Some(*v),
            ("fecn", FieldVal::Flag) => self.fecn = Some(true),
            ("becn", FieldVal::Bool(v)) => self.becn = Some(*v),
            ("becn", FieldVal::Flag) => self.becn = Some(true),
            ("frnlpid", FieldVal::U64(v)) => {
                self.frnlpid = Some(u8::try_from(*v).map_err(|_| "frnlpid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
