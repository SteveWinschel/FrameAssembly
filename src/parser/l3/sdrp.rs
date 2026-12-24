//! Source Demand Routing Protocol (SDRP) (`sdrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sdrp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sdrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrext",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "routelen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pointer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "routedata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sdrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sdrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sdrp, "sdrp", FIELDS, input)
}
