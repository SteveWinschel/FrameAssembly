//! Harman HiQnet Pro-Audio Control (`hiqnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hiqnet` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hiqnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hello",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "discoinfo",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reqaddr",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "multiparamset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "multiparamget",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hiqnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hiqnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hiqnet, "hiqnet", FIELDS, input)
}
