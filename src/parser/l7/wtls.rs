//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wtls` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wtls`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rectype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reclength",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "recseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reccipher",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wtls` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wtls_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wtls, "wtls", FIELDS, input)
}
