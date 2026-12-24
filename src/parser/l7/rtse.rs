//! ITU-T X.228 RTSE Reliable Transfer (`rtse`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtse` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtse`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "srcref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tpdusize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srctsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "dsttsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "spdu",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appctx",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "abssyn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "apduhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rtse` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtse_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtse, "rtse", FIELDS, input)
}
