//! Ethernet over EtherCAT (EoE) (`eoe`) Abstract Syntax Tree definitions.
//!
//! Standard: ETG.1000.6 EoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x02). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Ethernet over EtherCAT (EoE) (`eoe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EoeSpec {
    /// EtherCAT station address (ADP) (`adp`, range/enum: `0..65535`).
    pub adp: Option<u16>,
    /// Mailbox offset address (ADO) (`ado`, range/enum: `0..65535`).
    pub ado: Option<u16>,
    /// Mailbox priority (`mbprio`, range/enum: `0..3`).
    pub mbprio: Option<u8>,
    /// Mailbox counter (`mbcnt`, range/enum: `1..7`).
    pub mbcnt: Option<u8>,
    /// EoE frame type (0=FragReq, 1=InitReq, 2=InitRsp, 3=GetIP, 4=SetIP) (`eoetype`, range/enum: `0..15`).
    pub eoetype: Option<u8>,
    /// EoE virtual switch port (`eoeport`, range/enum: `0..15`).
    pub eoeport: Option<u8>,
    /// Last fragment flag (`lastfrag`, range/enum: `bool`).
    pub lastfrag: Option<bool>,
    /// Fragment number (`fragno`, range/enum: `0..63`).
    pub fragno: Option<u8>,
    /// Frame number (`frameno`, range/enum: `0..15`).
    pub frameno: Option<u8>,
    /// Working counter (`wkc`, range/enum: `0..65535`).
    pub wkc: Option<u16>,
}

impl<'a> EoeSpec {
    /// Applies a single parsed `eoe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("adp", FieldVal::U64(v)) => {
                self.adp = Some(u16::try_from(*v).map_err(|_| "adp out of range")?);
            }
            ("ado", FieldVal::U64(v)) => {
                self.ado = Some(u16::try_from(*v).map_err(|_| "ado out of range")?);
            }
            ("mbprio", FieldVal::U64(v)) => {
                self.mbprio = Some(u8::try_from(*v).map_err(|_| "mbprio out of range")?);
            }
            ("mbcnt", FieldVal::U64(v)) => {
                self.mbcnt = Some(u8::try_from(*v).map_err(|_| "mbcnt out of range")?);
            }
            ("eoetype", FieldVal::U64(v)) => {
                self.eoetype = Some(u8::try_from(*v).map_err(|_| "eoetype out of range")?);
            }
            ("eoeport", FieldVal::U64(v)) => {
                self.eoeport = Some(u8::try_from(*v).map_err(|_| "eoeport out of range")?);
            }
            ("lastfrag", FieldVal::Bool(v)) => self.lastfrag = Some(*v),
            ("lastfrag", FieldVal::Flag) => self.lastfrag = Some(true),
            ("fragno", FieldVal::U64(v)) => {
                self.fragno = Some(u8::try_from(*v).map_err(|_| "fragno out of range")?);
            }
            ("frameno", FieldVal::U64(v)) => {
                self.frameno = Some(u8::try_from(*v).map_err(|_| "frameno out of range")?);
            }
            ("wkc", FieldVal::U64(v)) => {
                self.wkc = Some(u16::try_from(*v).map_err(|_| "wkc out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
