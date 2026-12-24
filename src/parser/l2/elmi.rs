//! MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `elmi` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `elmi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "enquiry",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reporttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sendseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "recvseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datainst",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "evcid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "evcstatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uniname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cevlans",
        kind: FieldKind::Hex,
    },
];

/// Parses a `elmi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_elmi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Elmi, "elmi", FIELDS, input)
}
