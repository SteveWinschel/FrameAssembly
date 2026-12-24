//! IEEE 1722 ACF CAN (`acfcan`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acfcan` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acfcan`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "busid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "busdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "canid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fdf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "eff",
        kind: FieldKind::Bool,
    },
];

/// Parses a `acfcan` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acfcan_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acfcan, "acfcan", FIELDS, input)
}
