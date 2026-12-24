//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `snpp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `snpp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pagerid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "holduntil",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "covcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "level",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "alert",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Str,
    },
];

/// Parses a `snpp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_snpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Snpp, "snpp", FIELDS, input)
}
