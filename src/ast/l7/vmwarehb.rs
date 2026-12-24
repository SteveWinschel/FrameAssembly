//! VMware ESXi Heartbeat (`vmwarehb`) Abstract Syntax Tree definitions.
//!
//! Standard: VMware vSphere/ESXi Heartbeat UDP 902 (Wireshark packet-vmware-hb.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// VMware ESXi Heartbeat (`vmwarehb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VmwarehbSpec {
    /// VMware heartbeat magic/type (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// ESXi build number (`buildnum`, range/enum: `0..4294967295`).
    pub buildnum: Option<u32>,
    /// Server identifier (`serverid`, range/enum: `0..4294967295`).
    pub serverid: Option<u32>,
    /// Host key bytes (`hostkey`, range/enum: `bytes`).
    pub hostkey: Option<Vec<u8>>,
    /// Change generation counter (`changegen`, range/enum: `0..4294967295`).
    pub changegen: Option<u32>,
    /// Spec generation counter (`specgen`, range/enum: `0..4294967295`).
    pub specgen: Option<u32>,
    /// Bundle version (`bundlever`, range/enum: `0..4294967295`).
    pub bundlever: Option<u32>,
    /// Heartbeat counter (`hbcounter`, range/enum: `0..4294967295`).
    pub hbcounter: Option<u32>,
}

impl<'a> VmwarehbSpec {
    /// Applies a single parsed `vmwarehb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("buildnum", FieldVal::U64(v)) => {
                self.buildnum = Some(u32::try_from(*v).map_err(|_| "buildnum out of range")?);
            }
            ("serverid", FieldVal::U64(v)) => {
                self.serverid = Some(u32::try_from(*v).map_err(|_| "serverid out of range")?);
            }
            ("hostkey", FieldVal::Bytes(v)) => self.hostkey = Some(v.clone()),
            ("changegen", FieldVal::U64(v)) => {
                self.changegen = Some(u32::try_from(*v).map_err(|_| "changegen out of range")?);
            }
            ("specgen", FieldVal::U64(v)) => {
                self.specgen = Some(u32::try_from(*v).map_err(|_| "specgen out of range")?);
            }
            ("bundlever", FieldVal::U64(v)) => {
                self.bundlever = Some(u32::try_from(*v).map_err(|_| "bundlever out of range")?);
            }
            ("hbcounter", FieldVal::U64(v)) => {
                self.hbcounter = Some(u32::try_from(*v).map_err(|_| "hbcounter out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
