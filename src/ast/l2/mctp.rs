//! DMTF DSP0236 Management Component Transport Protocol (MCTP) base transport over LINUX_SLL2 (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) (`mctp`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// DMTF DSP0236 Management Component Transport Protocol (MCTP) base transport over LINUX_SLL2 (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) (`mctp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MctpSpec {
    /// Destination Endpoint ID (`0..=255`, default `10`).
    pub dsteid: Option<u8>,
    /// Source Endpoint ID (`0..=255`, default `11`).
    pub srceid: Option<u8>,
    /// Start of Message flag (default `true`).
    pub som: Option<bool>,
    /// End of Message flag (default `true`).
    pub eom: Option<bool>,
    /// Packet sequence number (`0..=3`, default `0`).
    pub pktseq: Option<u8>,
    /// Tag Owner flag (default `true`).
    pub to: Option<bool>,
    /// Message tag (`0..=7`, default `0`).
    pub tag: Option<u8>,
    /// Integrity Check bit (default `false`).
    pub ic: Option<bool>,
    /// MCTP message type (`0..=127`, default `126`).
    pub msgtype: Option<u8>,
}

impl<'a> MctpSpec {
    /// Applies a single parsed `mctp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsteid", FieldVal::U64(v)) => {
                self.dsteid = Some(u8::try_from(*v).map_err(|_| "dsteid out of range")?)
            }
            ("srceid", FieldVal::U64(v)) => {
                self.srceid = Some(u8::try_from(*v).map_err(|_| "srceid out of range")?)
            }
            ("som", FieldVal::Bool(v)) => self.som = Some(*v),
            ("som", FieldVal::Flag) => self.som = Some(true),
            ("eom", FieldVal::Bool(v)) => self.eom = Some(*v),
            ("eom", FieldVal::Flag) => self.eom = Some(true),
            ("pktseq", FieldVal::U64(v)) => {
                self.pktseq = Some(u8::try_from(*v).map_err(|_| "pktseq out of range")?)
            }
            ("to", FieldVal::Bool(v)) => self.to = Some(*v),
            ("to", FieldVal::Flag) => self.to = Some(true),
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u8::try_from(*v).map_err(|_| "tag out of range")?)
            }
            ("ic", FieldVal::Bool(v)) => self.ic = Some(*v),
            ("ic", FieldVal::Flag) => self.ic = Some(true),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
