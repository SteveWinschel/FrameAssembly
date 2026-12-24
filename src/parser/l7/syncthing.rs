//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `syncthing` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `syncthing`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "devicename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clientname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `syncthing` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_syncthing_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Syncthing, "syncthing", FIELDS, input)
}
