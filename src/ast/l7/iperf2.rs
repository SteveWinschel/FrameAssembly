//! iPerf2 Packet Data (`iperf2`) Abstract Syntax Tree definitions.
//!
//! Standard: iPerf 2.x Wire Header Format (default TCP/UDP 5001). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// iPerf2 Packet Data (`iperf2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iperf2Spec {
    /// UDP packet sequence number (negative marks end-of-test FIN) (`seqnum`, range/enum: `-2147483648..2147483647`).
    pub seqnum: Option<i32>,
    /// Send timestamp seconds (`sec`, range/enum: `0..4294967295`).
    pub sec: Option<u32>,
    /// Send timestamp microseconds (`usec`, range/enum: `0..999999`).
    pub usec: Option<u32>,
    /// Client header flags (`flags`, range/enum: `0..4294967295`).
    pub flags: Option<u32>,
    /// Parallel client threads (`numthreads`, range/enum: `0..65535`).
    pub numthreads: Option<u32>,
    /// Test target port (`clientport`, range/enum: `0..65535`).
    pub clientport: Option<u32>,
    /// Socket buffer length (`buflen`, range/enum: `0..4294967295`).
    pub buflen: Option<u32>,
    /// Target UDP bitrate bps (`bandwidth`, range/enum: `0..4294967295`).
    pub bandwidth: Option<u32>,
    /// Test amount (negative=time, positive=bytes) (`amount`, range/enum: `-2147483648..2147483647`).
    pub amount: Option<i32>,
}

impl<'a> Iperf2Spec {
    /// Applies a single parsed `iperf2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqnum", FieldVal::I64(v)) => {
                self.seqnum = Some(i32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("sec", FieldVal::U64(v)) => {
                self.sec = Some(u32::try_from(*v).map_err(|_| "sec out of range")?);
            }
            ("usec", FieldVal::U64(v)) => {
                self.usec = Some(u32::try_from(*v).map_err(|_| "usec out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("numthreads", FieldVal::U64(v)) => {
                self.numthreads = Some(u32::try_from(*v).map_err(|_| "numthreads out of range")?);
            }
            ("clientport", FieldVal::U64(v)) => {
                self.clientport = Some(u32::try_from(*v).map_err(|_| "clientport out of range")?);
            }
            ("buflen", FieldVal::U64(v)) => {
                self.buflen = Some(u32::try_from(*v).map_err(|_| "buflen out of range")?);
            }
            ("bandwidth", FieldVal::U64(v)) => {
                self.bandwidth = Some(u32::try_from(*v).map_err(|_| "bandwidth out of range")?);
            }
            ("amount", FieldVal::I64(v)) => {
                self.amount = Some(i32::try_from(*v).map_err(|_| "amount out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
