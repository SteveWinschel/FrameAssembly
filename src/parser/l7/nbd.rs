//! Network Block Device (NBD) (`nbd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nbd` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nbd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hsflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "optcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reqtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmdflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "handle",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "error",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "exportname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "datahex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nbd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nbd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nbd, "nbd", FIELDS, input)
}
