//! IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722.1-2013 §9. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvdeccaecpSpec {
    /// AECP message type (0=AEM_CMD, 1=AEM_RSP) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// AECP status code (`status`, range/enum: `0..31`).
    pub status: Option<u8>,
    /// Target Entity ID (`targetid`, range/enum: `0..18446744073709551615`).
    pub targetid: Option<u64>,
    /// Controller Entity ID (`ctrlid`, range/enum: `0..18446744073709551615`).
    pub ctrlid: Option<u64>,
    /// Sequence ID (`seqid`, range/enum: `0..65535`).
    pub seqid: Option<u16>,
    /// AEM command type (`cmdtype`, range/enum: `0..65535`).
    pub cmdtype: Option<u16>,
}

impl<'a> AvdeccaecpSpec {
    /// Applies a single parsed `avdeccaecp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("targetid", FieldVal::U64(v)) => self.targetid = Some(*v),
            ("ctrlid", FieldVal::U64(v)) => self.ctrlid = Some(*v),
            ("seqid", FieldVal::U64(v)) => {
                self.seqid = Some(u16::try_from(*v).map_err(|_| "seqid out of range")?);
            }
            ("cmdtype", FieldVal::U64(v)) => {
                self.cmdtype = Some(u16::try_from(*v).map_err(|_| "cmdtype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
