//! Kerberized Internet Negotiation of Key (`kink`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kink` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kink`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "create",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "delete",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "getsym",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ackmsg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "doi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "xid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nextpayload",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ackreq",
        kind: FieldKind::Flag,
    },
];

/// Parses a `kink` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kink_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kink, "kink", FIELDS, input)
}
