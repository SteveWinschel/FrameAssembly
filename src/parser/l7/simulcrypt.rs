//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `simulcrypt` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `simulcrypt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paramtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paramlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `simulcrypt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_simulcrypt_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Simulcrypt, "simulcrypt", FIELDS, input)
}
