//! Apache ActiveMQ OpenWire (`openwire`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `openwire` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `openwire`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmdid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "respreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "corrid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tight",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "cache",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `openwire` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_openwire_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Openwire, "openwire", FIELDS, input)
}
