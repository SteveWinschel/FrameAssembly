//! Multicast Source Discovery Protocol (MSDP) (`msdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msdp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sa",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "sareq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "saresp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "notify",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "entrycount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rpaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "prefixlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "sourceaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errsubcode",
        kind: FieldKind::U8,
    },
];

/// Parses a `msdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msdp, "msdp", FIELDS, input)
}
