//! Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lorapktfwd` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lorapktfwd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protover",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gweui",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "jsondata",
        kind: FieldKind::Str,
    },
];

/// Parses a `lorapktfwd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lorapktfwd_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lorapktfwd, "lorapktfwd", FIELDS, input)
}
