//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvdeccacmpSpec {
    /// AVTP control subtype (0xFA=ADP, 0xFB=AECP, 0xFC=ACMP) (`subtype`, range/enum: `250..252`).
    pub subtype: Option<u8>,
    /// AVDECC message type (0=ENTITY_AVAILABLE, 1=ENTITY_DEPARTING, 2=ENTITY_DISCOVER) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// ADP valid_time (2-second units) (`validtime`, range/enum: `0..31`).
    pub validtime: Option<u8>,
    /// 64-bit EUI-64 Entity ID (`entityid`, range/enum: `0..18446744073709551615`).
    pub entityid: Option<u64>,
    /// 64-bit Entity Model ID (`modelid`, range/enum: `0..18446744073709551615`).
    pub modelid: Option<u64>,
    /// Entity capabilities bitmask (`entitycaps`, range/enum: `0..4294967295`).
    pub entitycaps: Option<u32>,
    /// Talker stream sources count (`talkersources`, range/enum: `0..65535`).
    pub talkersources: Option<u16>,
    /// Talker capabilities bitmask (`talkercaps`, range/enum: `0..65535`).
    pub talkercaps: Option<u16>,
    /// Listener stream sinks count (`listenersinks`, range/enum: `0..65535`).
    pub listenersinks: Option<u16>,
    /// Listener capabilities bitmask (`listenercaps`, range/enum: `0..65535`).
    pub listenercaps: Option<u16>,
    /// Controller capabilities bitmask (`controllercaps`, range/enum: `0..4294967295`).
    pub controllercaps: Option<u32>,
    /// ADP available_index counter (`availableidx`, range/enum: `0..4294967295`).
    pub availableidx: Option<u32>,
}

impl<'a> AvdeccacmpSpec {
    /// Applies a single parsed `avdeccacmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("validtime", FieldVal::U64(v)) => {
                self.validtime = Some(u8::try_from(*v).map_err(|_| "validtime out of range")?);
            }
            ("entityid", FieldVal::U64(v)) => self.entityid = Some(*v),
            ("modelid", FieldVal::U64(v)) => self.modelid = Some(*v),
            ("entitycaps", FieldVal::U64(v)) => {
                self.entitycaps = Some(u32::try_from(*v).map_err(|_| "entitycaps out of range")?);
            }
            ("talkersources", FieldVal::U64(v)) => {
                self.talkersources =
                    Some(u16::try_from(*v).map_err(|_| "talkersources out of range")?);
            }
            ("talkercaps", FieldVal::U64(v)) => {
                self.talkercaps = Some(u16::try_from(*v).map_err(|_| "talkercaps out of range")?);
            }
            ("listenersinks", FieldVal::U64(v)) => {
                self.listenersinks =
                    Some(u16::try_from(*v).map_err(|_| "listenersinks out of range")?);
            }
            ("listenercaps", FieldVal::U64(v)) => {
                self.listenercaps =
                    Some(u16::try_from(*v).map_err(|_| "listenercaps out of range")?);
            }
            ("controllercaps", FieldVal::U64(v)) => {
                self.controllercaps =
                    Some(u32::try_from(*v).map_err(|_| "controllercaps out of range")?);
            }
            ("availableidx", FieldVal::U64(v)) => {
                self.availableidx =
                    Some(u32::try_from(*v).map_err(|_| "availableidx out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
