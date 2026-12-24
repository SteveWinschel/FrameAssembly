//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `roce` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `roce`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "grhver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flabel",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hlim",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sgid",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "dgid",
        kind: FieldKind::Ip,
    },
];

/// Parses a `roce` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_roce_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Roce, "roce", FIELDS, input)
}
