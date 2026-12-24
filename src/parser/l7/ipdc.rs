//! IP Device Control (SS7 over IP) (`ipdc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipdc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipdc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "recvseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sendseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "protid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tags",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "arq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rel",
        kind: FieldKind::Flag,
    },
];

/// Parses a `ipdc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipdc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipdc, "ipdc", FIELDS, input)
}
