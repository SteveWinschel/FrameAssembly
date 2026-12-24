//! Ethereum Node Discovery v5 (discv5) (`ethdiscv5`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ethdiscv5` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ethdiscv5`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "maskingiv",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "protocolid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "authsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "authdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ethdiscv5` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ethdiscv5_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ethdiscv5, "ethdiscv5", FIELDS, input)
}
