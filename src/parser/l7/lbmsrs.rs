//! 29West LBM Stateful Resolution Service (`lbmsrs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lbmsrs` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lbmsrs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "domainid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastpos",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "metadata",
        kind: FieldKind::Str,
    },
];

/// Parses a `lbmsrs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lbmsrs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lbmsrs, "lbmsrs", FIELDS, input)
}
