//! Scanner Access Now Easy (SANE Network) (`sane`) Abstract Syntax Tree definitions.
//!
//! Standard: SANE Network Protocol (saned, IANA TCP 6566). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Scanner Access Now Easy (SANE Network) (`sane`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SaneSpec<'a> {
    /// SANE RPC opcode (0=INIT, 1=GET_DEVICES, 2=OPEN, 3=CLOSE, 4=GET_OPTION_DESCRIPTORS, 5=CONTROL_OPTION, 6=GET_PARAMETERS, 7=START, 8=CANCEL, 9=AUTHORIZE, 10=EXIT) (`opcode`, range/enum: `0..=10`).
    pub opcode: Option<u32>,
    /// SANE version code (major&lt;&lt;24 | minor&lt;&lt;16 | build) (`sanever`, range/enum: `0x01000000..=0x010200FF`).
    pub sanever: Option<u32>,
    /// Username string for SANE_NET_INIT (`user`, range/enum: `0..127 ASCII chars`).
    pub user: Option<&'a str>,
    /// Scanner device name for SANE_NET_OPEN (`device`, range/enum: `0..127 ASCII chars`).
    pub device: Option<&'a str>,
    /// Scanner device handle (`handle`, range/enum: `0..=4294967295`).
    pub handle: Option<u32>,
    /// Option index for CONTROL_OPTION (`option`, range/enum: `0..=65535`).
    pub option: Option<u32>,
    /// Control action (0=GET_VALUE, 1=SET_VALUE, 2=SET_AUTO) (`action`, range/enum: `0..=2`).
    pub action: Option<u32>,
    /// Resource string for SANE_NET_AUTHORIZE (`resource`, range/enum: `0..127 ASCII chars`).
    pub resource: Option<&'a str>,
    /// SANE reply status (0=GOOD) (`status`, range/enum: `0..=11`).
    pub status: Option<u32>,
    /// Optional extra RPC arguments (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> SaneSpec<'a> {
    /// Applies a single parsed `sane` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("sanever", FieldVal::U64(v)) => {
                self.sanever = Some(u32::try_from(*v).map_err(|_| "sanever out of range")?)
            }
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("device", FieldVal::Str(v)) => self.device = Some(*v),
            ("handle", FieldVal::U64(v)) => {
                self.handle = Some(u32::try_from(*v).map_err(|_| "handle out of range")?)
            }
            ("option", FieldVal::U64(v)) => {
                self.option = Some(u32::try_from(*v).map_err(|_| "option out of range")?)
            }
            ("action", FieldVal::U64(v)) => {
                self.action = Some(u32::try_from(*v).map_err(|_| "action out of range")?)
            }
            ("resource", FieldVal::Str(v)) => self.resource = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
