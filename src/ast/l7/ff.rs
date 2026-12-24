//! FOUNDATION Fieldbus HSE (`ff`) Abstract Syntax Tree definitions.
//!
//! Standard: FF-588 / IEC 61158-6-5 (High Speed Ethernet). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// FOUNDATION Fieldbus HSE (`ff`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FfSpec {
    /// FDA message header version ('ff.hdr.ver'). (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// FDA options bitmask ('msg_num'/'invoke_id'/'timestamp'/'ext_ctrl'/'pad'). (`opts`, range/enum: `0x00..=0xff`).
    pub opts: Option<u8>,
    /// FDA protocol ID ('0'=unused, '1'=FDA, '2'=SM, '3'=FMS, '4'=LAN). (`protoid`, range/enum: `0..=63`).
    pub protoid: Option<u8>,
    /// Confirmed message type ('0'=request, '1'=response, '2'=error, '3'=unconfirmed). (`msgclass`, range/enum: `0..=3`).
    pub msgclass: Option<u8>,
    /// Set confirmed service flag bit ('ff.hdr_srv.confirm_flag'). (`confirmed`, range/enum: `bool`).
    pub confirmed: Option<bool>,
    /// FDA/FMS/SM/LAN service ID ('ff.hdr_srv.service_id'). (`service`, range/enum: `0..=127`).
    pub service: Option<u8>,
    /// FDA endpoint address ('ff.hdr.fda_addr'). (`fdaaddr`, range/enum: `0..=0xffffffff`).
    pub fdaaddr: Option<u32>,
    /// Optional trailer message number ('ff.trailer.msg_num'). (`msgnum`, range/enum: `0..=0xffffffff`).
    pub msgnum: Option<u32>,
    /// Optional trailer invoke ID ('ff.trailer.invoke_id'). (`invokeid`, range/enum: `0..=0xffffffff`).
    pub invokeid: Option<u32>,
    /// Optional 64-bit trailer timestamp ('ff.trailer.time_stamp'). (`timestamp`, range/enum: `0..=0xffffffffffffffff`).
    pub timestamp: Option<u64>,
    /// Optional extended control trailer word ('ff.trailer.extended_control_field'). (`extctrl`, range/enum: `0..=0xffffffff`).
    pub extctrl: Option<u32>,
    /// Trailer alignment pad length ('ff.hdr.opts.pad'). (`padlen`, range/enum: `0..=7`).
    pub padlen: Option<u8>,
}

impl<'a> FfSpec {
    /// Applies a single parsed `ff` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("opts", FieldVal::U64(v)) => {
                self.opts = Some(u8::try_from(*v).map_err(|_| "opts out of range")?)
            }
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u8::try_from(*v).map_err(|_| "protoid out of range")?)
            }
            ("msgclass", FieldVal::U64(v)) => {
                self.msgclass = Some(u8::try_from(*v).map_err(|_| "msgclass out of range")?)
            }
            ("confirmed", FieldVal::Bool(v)) => self.confirmed = Some(*v),
            ("confirmed", FieldVal::Flag) => self.confirmed = Some(true),
            ("service", FieldVal::U64(v)) => {
                self.service = Some(u8::try_from(*v).map_err(|_| "service out of range")?)
            }
            ("fdaaddr", FieldVal::U64(v)) => {
                self.fdaaddr = Some(u32::try_from(*v).map_err(|_| "fdaaddr out of range")?)
            }
            ("msgnum", FieldVal::U64(v)) => {
                self.msgnum = Some(u32::try_from(*v).map_err(|_| "msgnum out of range")?)
            }
            ("invokeid", FieldVal::U64(v)) => {
                self.invokeid = Some(u32::try_from(*v).map_err(|_| "invokeid out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("extctrl", FieldVal::U64(v)) => {
                self.extctrl = Some(u32::try_from(*v).map_err(|_| "extctrl out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
