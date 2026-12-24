//! Cisco PIM Auto-RP (`autorp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `autorp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `autorp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "announce",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "discovery",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rpcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rpaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "pimver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "negative",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "prefixlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupaddr",
        kind: FieldKind::Ip,
    },
];

/// Parses a `autorp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_autorp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Autorp, "autorp", FIELDS, input)
}
