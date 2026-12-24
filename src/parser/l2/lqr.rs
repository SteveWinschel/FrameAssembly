//! PPP Link Quality Report (`lqr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lqr` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lqr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "magicnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastoutlqrs",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastoutpkts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastoutocts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerinlqrs",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerinpkts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerindisc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerinerrs",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerinocts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peeroutpkts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peeroutocts",
        kind: FieldKind::U32,
    },
];

/// Parses a `lqr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lqr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lqr, "lqr", FIELDS, input)
}
