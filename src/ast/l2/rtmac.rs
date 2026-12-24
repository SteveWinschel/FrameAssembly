//! RTnet Real-Time MAC / TDMA (`rtmac`) Abstract Syntax Tree definitions.
//!
//! Standard: RTnet RTmac v2 / TDMA Discipline (EtherType 0x9021). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// RTnet Real-Time MAC / TDMA (`rtmac`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtmacSpec {
    /// RTmac discipline type ('0x0001'=TDMA, 'rtmac.header.type'). (`discipline`, range/enum: `0x0001..=0xffff`).
    pub discipline: Option<u16>,
    /// RTmac header version ('rtmac.header.ver'). (`version`, range/enum: `1..=2`).
    pub version: Option<u8>,
    /// RTmac tunneling flag ('rtmac.header.flags.tunnel'). (`tunnel`, range/enum: `bool`).
    pub tunnel: Option<bool>,
    /// TDMA discipline version ('tdma.ver'). (`tdmaver`, range/enum: `0x0000..=0xffff`).
    pub tdmaver: Option<u16>,
    /// TDMA message ID ('0x0000'=Sync, '0x0010'=ReqCal, '0x0011'=RplCal). (`msgid`, range/enum: `0x0000..=0x0012`).
    pub msgid: Option<u16>,
    /// TDMA sync cycle number ('tdma.sync.cycle'). (`cycle`, range/enum: `0..=0xffffffff`).
    pub cycle: Option<u32>,
    /// Transmission timestamp in ns ('tdma.sync.xmit_stamp'). (`xmitstamp`, range/enum: `0..=0xffffffffffffffff`).
    pub xmitstamp: Option<u64>,
    /// Scheduled transmission timestamp in ns ('tdma.sync.sched_xmit'). (`schedxmit`, range/enum: `0..=0xffffffffffffffff`).
    pub schedxmit: Option<u64>,
    /// Calibration request reply cycle ('tdma.req_cal.rpl_cycle'). (`rplcycle`, range/enum: `0..=0xffffffff`).
    pub rplcycle: Option<u32>,
    /// Calibration request reply slot offset ('tdma.req_cal.rpl_slot'). (`rplslot`, range/enum: `0..=0xffffffffffffffff`).
    pub rplslot: Option<u64>,
    /// Calibration reply original request timestamp ('tdma.rpl_cal.req_stamp'). (`reqstamp`, range/enum: `0..=0xffffffffffffffff`).
    pub reqstamp: Option<u64>,
    /// Calibration reply reception timestamp ('tdma.rpl_cal.rcv_stamp'). (`rcvstamp`, range/enum: `0..=0xffffffffffffffff`).
    pub rcvstamp: Option<u64>,
}

impl<'a> RtmacSpec {
    /// Applies a single parsed `rtmac` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("discipline", FieldVal::U64(v)) => {
                self.discipline = Some(u16::try_from(*v).map_err(|_| "discipline out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("tunnel", FieldVal::Bool(v)) => self.tunnel = Some(*v),
            ("tunnel", FieldVal::Flag) => self.tunnel = Some(true),
            ("tdmaver", FieldVal::U64(v)) => {
                self.tdmaver = Some(u16::try_from(*v).map_err(|_| "tdmaver out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("cycle", FieldVal::U64(v)) => {
                self.cycle = Some(u32::try_from(*v).map_err(|_| "cycle out of range")?)
            }
            ("xmitstamp", FieldVal::U64(v)) => self.xmitstamp = Some(*v),
            ("schedxmit", FieldVal::U64(v)) => self.schedxmit = Some(*v),
            ("rplcycle", FieldVal::U64(v)) => {
                self.rplcycle = Some(u32::try_from(*v).map_err(|_| "rplcycle out of range")?)
            }
            ("rplslot", FieldVal::U64(v)) => self.rplslot = Some(*v),
            ("reqstamp", FieldVal::U64(v)) => self.reqstamp = Some(*v),
            ("rcvstamp", FieldVal::U64(v)) => self.rcvstamp = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
