//! DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dnp3sa` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dnp3sa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "appfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "savar",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "challengeseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "usrnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macalg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "macdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dnp3sa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dnp3sa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dnp3sa, "dnp3sa", FIELDS, input)
}
