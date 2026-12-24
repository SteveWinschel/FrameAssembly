//! PacketCable Key Management (`pktc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pktc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pktc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "kmmid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "doi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "wakeup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "apreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aprep",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rekey",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "err",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pktc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pktc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pktc, "pktc", FIELDS, input)
}
