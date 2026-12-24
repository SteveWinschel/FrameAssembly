//! evolved Common Public Radio Interface (`ecpri`) Abstract Syntax Tree definitions.
//!
//! Standard: eCPRI v2.0. Layer: `L2` (`L2OptionalUdp`).

use crate::ast::field_bag::FieldVal;

/// evolved Common Public Radio Interface (`ecpri`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcpriSpec {
    /// Message Type 0x05 (One-Way Delay Measurement) (`owdelay`, range/enum: `bool`).
    pub owdelay: bool,
    /// Message Type 0x06 (Remote Reset) (`remotereset`, range/enum: `bool`).
    pub remotereset: bool,
    /// Message Type 0x07 (Event Indication) (`eventind`, range/enum: `bool`).
    pub eventind: bool,
    /// Message Type 0x00 (IQ Data) (`iqdata`, range/enum: `bool`).
    pub iqdata: bool,
    /// Message Type 0x01 (Bit Sequence) (`bitseq`, range/enum: `bool`).
    pub bitseq: bool,
    /// Message Type 0x02 (Real-Time Control Data) (`rtctrl`, range/enum: `bool`).
    pub rtctrl: bool,
    /// Message Type 0x03 (Generic Data Transfer) (`genxfer`, range/enum: `bool`).
    pub genxfer: bool,
    /// Message Type 0x04 (Remote Memory Access) (`rmemaccess`, range/enum: `bool`).
    pub rmemaccess: bool,
    /// 4-bit eCPRI protocol revision (`revision`, range/enum: `0..15`).
    pub revision: Option<u8>,
    /// C-bit concatenation flag (`concat`, range/enum: `bool`).
    pub concat: bool,
    /// eCPRI message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Measurement ID for OWD (type 0x05) (`measid`, range/enum: `0..255`).
    pub measid: Option<u8>,
    /// Action Type for OWD (0=Request, 1=Resp, 2=FollowUp) (`actiontype`, range/enum: `0..5`).
    pub actiontype: Option<u8>,
    /// 8-byte compensation value (scaled ns) (`compvalue`, range/enum: `0..2^64-1`).
    pub compvalue: Option<u64>,
    /// Reset ID for Remote Reset (type 0x06) (`resetid`, range/enum: `0..65535`).
    pub resetid: Option<u16>,
}

impl<'a> EcpriSpec {
    /// Applies a single parsed `ecpri` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("owdelay", FieldVal::Flag) => self.owdelay = true,
            ("remotereset", FieldVal::Flag) => self.remotereset = true,
            ("eventind", FieldVal::Flag) => self.eventind = true,
            ("iqdata", FieldVal::Flag) => self.iqdata = true,
            ("bitseq", FieldVal::Flag) => self.bitseq = true,
            ("rtctrl", FieldVal::Flag) => self.rtctrl = true,
            ("genxfer", FieldVal::Flag) => self.genxfer = true,
            ("rmemaccess", FieldVal::Flag) => self.rmemaccess = true,
            ("revision", FieldVal::U64(v)) => {
                self.revision = Some(u8::try_from(*v).map_err(|_| "revision out of range")?)
            }
            ("concat", FieldVal::Flag) => self.concat = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("measid", FieldVal::U64(v)) => {
                self.measid = Some(u8::try_from(*v).map_err(|_| "measid out of range")?)
            }
            ("actiontype", FieldVal::U64(v)) => {
                self.actiontype = Some(u8::try_from(*v).map_err(|_| "actiontype out of range")?)
            }
            ("compvalue", FieldVal::U64(v)) => self.compvalue = Some(*v),
            ("resetid", FieldVal::U64(v)) => {
                self.resetid = Some(u16::try_from(*v).map_err(|_| "resetid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
