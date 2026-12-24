//! Unlicensed Mobile Access (GAN) (`uma`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uma` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uma`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "regrequest",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regaccept",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regreject",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "deregister",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "discovreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "discovacc",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "skip",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ies",
        kind: FieldKind::Hex,
    },
];

/// Parses a `uma` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uma_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uma, "uma", FIELDS, input)
}
