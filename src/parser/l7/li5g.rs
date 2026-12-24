//! ETSI 5G Lawful Interception (X2/X3) (`li5g`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `li5g` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `li5g`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "payloadfmt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "direction",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "xid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "domainid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nfid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `li5g` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_li5g_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Li5g, "li5g", FIELDS, input)
}
