//! ITU-T Q.921 LAPD over UDP (`lapd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lapd` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lapd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sapi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cr",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tei",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ftype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sendseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "l3bytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lapd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lapd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lapd, "lapd", FIELDS, input)
}
