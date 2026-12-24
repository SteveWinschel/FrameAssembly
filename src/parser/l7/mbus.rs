//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mbus` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mbus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "frametype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ci",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "manuf",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mbusver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "devtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "accessno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "userdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U8,
    },
];

/// Parses a `mbus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mbus_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mbus, "mbus", FIELDS, input)
}
