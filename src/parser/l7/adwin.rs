//! ADwin Communication Protocol (`adwin`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `adwin` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `adwin`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pktindex",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "val1",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "val2",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "val3",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "blocksize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "address",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fifono",
        kind: FieldKind::U32,
    },
];

/// Parses a `adwin` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_adwin_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Adwin, "adwin", FIELDS, input)
}
