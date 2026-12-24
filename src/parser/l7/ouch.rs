//! Nasdaq OUCH Order Entry (`ouch`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ouch` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ouch`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ordertoken",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "buysell",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "shares",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "stock",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "price",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tif",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "firm",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "display",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "capacity",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "iso",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "minqty",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "crosstype",
        kind: FieldKind::Str,
    },
];

/// Parses a `ouch` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ouch_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ouch, "ouch", FIELDS, input)
}
