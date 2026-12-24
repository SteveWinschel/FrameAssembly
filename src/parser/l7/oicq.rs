//! Tencent OICQ / QQ Instant Messaging (`oicq`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `oicq` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `oicq`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "qqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `oicq` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_oicq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Oicq, "oicq", FIELDS, input)
}
