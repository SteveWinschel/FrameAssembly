//! Wake-on-LAN Magic Packet (WoL) (`wol`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wol` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wol`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "targetmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "syncbytes",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "repetitions",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "secureon",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "broadcast",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "unicast",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "porttag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "repeatcount",
        kind: FieldKind::U8,
    },
];

/// Parses a `wol` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wol_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wol, "wol", FIELDS, input)
}
