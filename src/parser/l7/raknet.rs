//! RakNet / Minecraft Bedrock UDP Protocol (`raknet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `raknet` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `raknet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "clientguid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "protover",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtusize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "usesec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "serverid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `raknet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_raknet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Raknet, "raknet", FIELDS, input)
}
