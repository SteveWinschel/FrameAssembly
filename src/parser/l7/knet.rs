//! kNet Binary Networking Protocol (`knet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `knet` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `knet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "contentid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "inorder",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reliable",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ping",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pong",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "disconnect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `knet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_knet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Knet, "knet", FIELDS, input)
}
