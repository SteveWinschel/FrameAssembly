//! D-Bus Wire Protocol (`dbus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dbus` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dbus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "endian",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serial",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fieldslen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dbus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dbus_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dbus, "dbus", FIELDS, input)
}
