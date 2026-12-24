//! Banyan VINES IP (`vinesip`) Abstract Syntax Tree definitions.
//!
//! Standard: Banyan VINES Protocol Definition (000605-000). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Banyan VINES IP (`vinesip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VinesipSpec {
    /// VINES IP checksum (0xFFFF = none) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Total VIP packet length (`length`, range/enum: `18..1500`).
    pub length: Option<u16>,
    /// Transport control byte (hops/flags) (`tctrl`, range/enum: `0..255`).
    pub tctrl: Option<u8>,
    /// Hop count (tctrl low nibble) (`hops`, range/enum: `0..15`).
    pub hops: Option<u8>,
    /// VIP protocol (1=IPC, 2=SPP, 4=ARP, 5=RTP, 6=ICP) (`protocol`, range/enum: `0..255`).
    pub protocol: Option<u8>,
    /// Destination network number (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Destination subnetwork number (`dstsub`, range/enum: `0..65535`).
    pub dstsub: Option<u16>,
    /// Source network number (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Source subnetwork number (`srcsub`, range/enum: `0..65535`).
    pub srcsub: Option<u16>,
    /// Shorthand for protocol=1 (`ipc`, range/enum: `bool`).
    pub ipc: Option<bool>,
    /// Shorthand for protocol=2 (`spp`, range/enum: `bool`).
    pub spp: Option<bool>,
    /// Shorthand for protocol=4 (`arp`, range/enum: `bool`).
    pub arp: Option<bool>,
    /// Shorthand for protocol=5 (`rtp`, range/enum: `bool`).
    pub rtp: Option<bool>,
}

impl<'a> VinesipSpec {
    /// Applies a single parsed `vinesip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("tctrl", FieldVal::U64(v)) => {
                self.tctrl = Some(u8::try_from(*v).map_err(|_| "tctrl out of range")?)
            }
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?)
            }
            ("protocol", FieldVal::U64(v)) => {
                self.protocol = Some(u8::try_from(*v).map_err(|_| "protocol out of range")?)
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u32::try_from(*v).map_err(|_| "dstnet out of range")?)
            }
            ("dstsub", FieldVal::U64(v)) => {
                self.dstsub = Some(u16::try_from(*v).map_err(|_| "dstsub out of range")?)
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("srcsub", FieldVal::U64(v)) => {
                self.srcsub = Some(u16::try_from(*v).map_err(|_| "srcsub out of range")?)
            }
            ("ipc", FieldVal::Bool(v)) => self.ipc = Some(*v),
            ("ipc", FieldVal::Flag) => self.ipc = Some(true),
            ("spp", FieldVal::Bool(v)) => self.spp = Some(*v),
            ("spp", FieldVal::Flag) => self.spp = Some(true),
            ("arp", FieldVal::Bool(v)) => self.arp = Some(*v),
            ("arp", FieldVal::Flag) => self.arp = Some(true),
            ("rtp", FieldVal::Bool(v)) => self.rtp = Some(*v),
            ("rtp", FieldVal::Flag) => self.rtp = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
