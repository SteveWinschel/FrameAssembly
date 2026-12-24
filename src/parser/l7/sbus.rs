//! SAIA Ether-S-Bus (`sbus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sbus` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sbus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "attr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmdext",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "baseaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "blocktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blocknr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nakcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "badcrc",
        kind: FieldKind::Bool,
    },
];

/// Parses a `sbus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sbus_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sbus, "sbus", FIELDS, input)
}
