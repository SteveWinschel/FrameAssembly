//! Ethereum Node Discovery v4 (discv4) (`ethdiscv4`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ethdiscv4` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ethdiscv4`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dochash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sig",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pktkind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rlpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ethdiscv4` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ethdiscv4_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ethdiscv4, "ethdiscv4", FIELDS, input)
}
