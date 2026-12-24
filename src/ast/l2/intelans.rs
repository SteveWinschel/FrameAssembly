//! Intel ANS NIC Teaming Probe (`intelans`) Abstract Syntax Tree definitions.
//!
//! Standard: Intel Advanced Networking Services Probe (EtherType 0x886D). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Intel ANS NIC Teaming Probe (`intelans`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntelansSpec {
    /// ANS application ID (`appid`, range/enum: `0..65535`).
    pub appid: Option<u16>,
    /// ANS protocol revision ID (`revid`, range/enum: `0..65535`).
    pub revid: Option<u16>,
    /// Probe sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Sender adapter ID (`senderid`, range/enum: `0..4294967295`).
    pub senderid: Option<u32>,
    /// NIC team identifier (`teamid`, range/enum: `0..4294967295`).
    pub teamid: Option<u32>,
}

impl<'a> IntelansSpec {
    /// Applies a single parsed `intelans` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("appid", FieldVal::U64(v)) => {
                self.appid = Some(u16::try_from(*v).map_err(|_| "appid out of range")?);
            }
            ("revid", FieldVal::U64(v)) => {
                self.revid = Some(u16::try_from(*v).map_err(|_| "revid out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("senderid", FieldVal::U64(v)) => {
                self.senderid = Some(u32::try_from(*v).map_err(|_| "senderid out of range")?);
            }
            ("teamid", FieldVal::U64(v)) => {
                self.teamid = Some(u32::try_from(*v).map_err(|_| "teamid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
