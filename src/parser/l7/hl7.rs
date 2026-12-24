//! Health Level Seven v2.x (HL7 over MLLP) (`hl7`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hl7` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hl7`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sendingapp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sendingfac",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recvapp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recvfac",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtime",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "controlid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "procid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hl7ver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mllp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "segments",
        kind: FieldKind::Str,
    },
];

/// Parses a `hl7` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hl7_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hl7, "hl7", FIELDS, input)
}
