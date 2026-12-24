//! Linux-CAN socketcand TCP Daemon (`socketcand`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `socketcand` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `socketcand`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "iface",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "args",
        kind: FieldKind::Str,
    },
];

/// Parses a `socketcand` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_socketcand_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Socketcand, "socketcand", FIELDS, input)
}
