//! SAIA Ether-S-I/O (`esio`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `esio` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `esio`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tlgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "esiolen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tlgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcstation",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nbrtransfers",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transferid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dststation",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "iodata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "riostatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "riolost",
        kind: FieldKind::U8,
    },
];

/// Parses a `esio` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_esio_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Esio, "esio", FIELDS, input)
}
