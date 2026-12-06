//! 4G LTE X2 Application Protocol (X2AP, 3GPP TS 36.423) Abstract Syntax Tree definitions.
//!
//! This module defines [`X2apSpec`], the zero-copy AST representation of an ITU-T X.691 APER
//! `X2AP-PDU` inter-eNB signaling message transported over SCTP port `36422` (PPID `27`). X2AP
//! handles direct eNB-to-eNB setup (`X2SetupRequest`, `X2SetupResponse`), LTE handover
//! preparation (`HandoverRequest`), and interface resets (`ResetRequest`) carrying 3GPP PLMN
//! and 20-bit macro eNB identities.

/// 4G LTE X2 Application Protocol (X2AP, 3GPP TS 36.423) specification.
///
/// Syntax mapping: `x2ap [x2setupreq | x2setupresp | handoverreq | reset] [enbid <u32>] [mcc <str>] [mnc <str>]`
#[doc(alias = "x2ap")]
#[doc(alias = "3GPP TS 36.423")]
#[doc(alias = "36422")]
#[doc(alias = "x2setupreq")]
#[doc(alias = "x2setupresp")]
#[doc(alias = "handoverreq")]
#[doc(alias = "reset")]
#[doc(alias = "enbid")]
#[doc(alias = "mcc")]
#[doc(alias = "mnc")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X2apSpec<'a> {
    /// Emit `X2SetupRequest` (`InitiatingMessage`, `procedureCode = 6`, zero-arg default).
    pub is_x2_setup_req: bool,
    /// Emit `X2SetupResponse` (`SuccessfulOutcome`, `procedureCode = 6`).
    pub is_x2_setup_resp: bool,
    /// Emit `HandoverRequest` (`InitiatingMessage`, `procedureCode = 0`).
    pub is_handover_req: bool,
    /// Emit `ResetRequest` (`InitiatingMessage`, `procedureCode = 7`).
    pub is_reset: bool,
    /// Optional 20-bit macro `eNB-ID` (or `Old-eNB-UE-X2AP-ID` on handovers, default `1`).
    pub enb_id: Option<u32>,
    /// Optional 3-digit Mobile Country Code string for `PLMN-Identity` (default `"001"`).
    pub mcc: Option<&'a str>,
    /// Optional 2- or 3-digit Mobile Network Code string for `PLMN-Identity` (default `"01"`).
    pub mnc: Option<&'a str>,
}
