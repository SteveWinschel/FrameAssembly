//! Dynamic Link Exchange Protocol (DLEP) (`dlep`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8175. Layer: `L3` (`L3DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Dynamic Link Exchange Protocol (DLEP) (`dlep`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DlepSpec<'a> {
    /// DLEP type (1=PeerDisc, 2=PeerOffer, 3=SessInit, 5=Heartbeat, 10=DestUp, 12=LinkMetrics) (`msgtype`, range/enum: `1..16`).
    pub msgtype: Option<u16>,
    /// Shorthand for Peer Discovery (1) (`discovery`, range/enum: `bool`).
    pub discovery: Option<bool>,
    /// Shorthand for Peer Offer (2) (`offer`, range/enum: `bool`).
    pub offer: Option<bool>,
    /// Shorthand for Session Init (3) (`init`, range/enum: `bool`).
    pub init: Option<bool>,
    /// Shorthand for Heartbeat (5) (`heartbeat`, range/enum: `bool`).
    pub heartbeat: Option<bool>,
    /// Shorthand for Session Termination (6) (`terminate`, range/enum: `bool`).
    pub terminate: Option<bool>,
    /// Shorthand for Destination Up (10) (`destup`, range/enum: `bool`).
    pub destup: Option<bool>,
    /// Shorthand for Link Metrics Update (12) (`metrics`, range/enum: `bool`).
    pub metrics: Option<bool>,
    /// Optional Peer Type data item (`peer`, range/enum: `ASCII`).
    pub peer: Option<&'a str>,
    /// Optional MAC Address data item (`macaddr`, range/enum: `MAC`).
    pub macaddr: Option<[u8; 6]>,
    /// Optional Max Data Rate (bps) (`mdr`, range/enum: `0..2^64-1`).
    pub mdr: Option<u64>,
    /// Optional Latency (us) (`latency`, range/enum: `0..2^64-1`).
    pub latency: Option<u64>,
    /// Optional Heartbeat Interval (ms) (`interval`, range/enum: `0..4294967295`).
    pub interval: Option<u32>,
}

impl<'a> DlepSpec<'a> {
    /// Applies a single parsed `dlep` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("discovery", FieldVal::Bool(v)) => self.discovery = Some(*v),
            ("discovery", FieldVal::Flag) => self.discovery = Some(true),
            ("offer", FieldVal::Bool(v)) => self.offer = Some(*v),
            ("offer", FieldVal::Flag) => self.offer = Some(true),
            ("init", FieldVal::Bool(v)) => self.init = Some(*v),
            ("init", FieldVal::Flag) => self.init = Some(true),
            ("heartbeat", FieldVal::Bool(v)) => self.heartbeat = Some(*v),
            ("heartbeat", FieldVal::Flag) => self.heartbeat = Some(true),
            ("terminate", FieldVal::Bool(v)) => self.terminate = Some(*v),
            ("terminate", FieldVal::Flag) => self.terminate = Some(true),
            ("destup", FieldVal::Bool(v)) => self.destup = Some(*v),
            ("destup", FieldVal::Flag) => self.destup = Some(true),
            ("metrics", FieldVal::Bool(v)) => self.metrics = Some(*v),
            ("metrics", FieldVal::Flag) => self.metrics = Some(true),
            ("peer", FieldVal::Str(v)) => self.peer = Some(*v),
            ("macaddr", FieldVal::Mac(v)) => self.macaddr = Some(*v),
            ("mdr", FieldVal::U64(v)) => self.mdr = Some(*v),
            ("latency", FieldVal::U64(v)) => self.latency = Some(*v),
            ("interval", FieldVal::U64(v)) => {
                self.interval = Some(u32::try_from(*v).map_err(|_| "interval out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
