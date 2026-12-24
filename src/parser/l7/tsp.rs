//! BSD Time Synchronization Protocol (timed) (`tsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tsp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "usec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hopcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
];

/// Parses a `tsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tsp, "tsp", FIELDS, input)
}
