//! IPv6 Hop-by-Hop Options Header (`hopopt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hopopt` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hopopt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrextlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ralert",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hopopt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hopopt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hopopt, "hopopt", FIELDS, input)
}
