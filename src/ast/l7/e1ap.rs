//! 5G NR E1 Application Protocol (E1AP, 3GPP TS 38.463) Abstract Syntax Tree definitions.
//!
//! This module defines [`E1apSpec`], the zero-copy AST representation of an ITU-T X.691 APER
//! `E1AP-PDU` control message transported over SCTP port `38462` (PPID `64`). E1AP operates
//! between a disaggregated gNB-CU-CP (control plane) and gNB-CU-UP (user plane) for E1 setup
//! (`GNB-CU-UP-E1SetupRequest`, `GNB-CU-UP-E1SetupResponse`), resets (`Reset`), and UE bearer
//! context setup procedures (`BearerContextSetupRequest`).

/// 5G NR E1 Application Protocol (E1AP, 3GPP TS 38.463) specification.
///
/// Syntax mapping: `e1ap [e1setupreq | e1setupresp | reset | bearerctxsetupreq] [transid <u8>] [gnbcuupname <str>]`
#[doc(alias = "e1ap")]
#[doc(alias = "3GPP TS 38.463")]
#[doc(alias = "38462")]
#[doc(alias = "e1setupreq")]
#[doc(alias = "e1setupresp")]
#[doc(alias = "reset")]
#[doc(alias = "bearerctxsetupreq")]
#[doc(alias = "transid")]
#[doc(alias = "gnbcuupname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct E1apSpec<'a> {
    /// Emit `GNB-CU-UP-E1SetupRequest` (`InitiatingMessage`, `procedureCode = 3`, zero-arg default).
    pub is_e1_setup_req: bool,
    /// Emit `GNB-CU-UP-E1SetupResponse` (`SuccessfulOutcome`, `procedureCode = 3`).
    pub is_e1_setup_resp: bool,
    /// Emit `Reset` (`InitiatingMessage`, `procedureCode = 0`).
    pub is_reset: bool,
    /// Emit `BearerContextSetupRequest` (`InitiatingMessage`, `procedureCode = 8`).
    pub is_bearer_ctx_setup_req: bool,
    /// Optional 8-bit `TransactionID` (or `gNB-CU-CP-UE-E1AP-ID` on bearer setup, default `1`).
    pub trans_id: Option<u8>,
    /// Optional `gNB-CU-UP-Name` (or `gNB-CU-CP-Name` on setup responses) `PrintableString`.
    pub gnb_cu_up_name: Option<&'a str>,
}
