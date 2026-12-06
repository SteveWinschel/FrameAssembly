//! 5G NG-RAN Xn Application Protocol (XnAP, 3GPP TS 38.423) Abstract Syntax Tree definitions.
//!
//! This module defines [`XnapSpec`], the zero-copy AST representation of an ITU-T X.691 APER
//! `XnAP-PDU` control-plane frame transported over SCTP port `38422` (PPID `61`). XnAP manages
//! the 5G inter-gNB interface for Xn setup (`XnSetupRequest`, `XnSetupResponse`), inter-node
//! handover preparation (`HandoverRequest`), and interface resets (`ResetRequest`) with PLMN
//! identities and global gNB identifiers.

/// 5G NG-RAN Xn Application Protocol (XnAP, 3GPP TS 38.423) specification.
///
/// Syntax mapping: `xnap [xnsetupreq | xnsetupresp | handoverreq | ngreset] [gnbid <u32>] [mcc <str>] [mnc <str>]`
#[doc(alias = "xnap")]
#[doc(alias = "3GPP TS 38.423")]
#[doc(alias = "38422")]
#[doc(alias = "xnsetupreq")]
#[doc(alias = "xnsetupresp")]
#[doc(alias = "handoverreq")]
#[doc(alias = "ngreset")]
#[doc(alias = "gnbid")]
#[doc(alias = "mcc")]
#[doc(alias = "mnc")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XnapSpec<'a> {
    /// Emit `XnSetupRequest` (`InitiatingMessage`, `procedureCode = 17`, zero-arg default).
    pub is_xn_setup_req: bool,
    /// Emit `XnSetupResponse` (`SuccessfulOutcome`, `procedureCode = 17`).
    pub is_xn_setup_resp: bool,
    /// Emit `HandoverRequest` (`InitiatingMessage`, `procedureCode = 0`).
    pub is_handover_req: bool,
    /// Emit `ResetRequest` (`InitiatingMessage`, `procedureCode = 20`).
    pub is_ng_reset: bool,
    /// Optional 32-bit `gNB-ID` (or `M-NG-RANnodeUEXnAPID` on handover requests).
    pub gnb_id: Option<u32>,
    /// Optional 3-digit Mobile Country Code string for `PLMN-Identity` (default `"001"`).
    pub mcc: Option<&'a str>,
    /// Optional 2- or 3-digit Mobile Network Code string for `PLMN-Identity` (default `"01"`).
    pub mnc: Option<&'a str>,
}
