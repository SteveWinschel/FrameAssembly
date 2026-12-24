//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `busmirroring` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `busmirroring`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sec",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "nsec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nettype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "netid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "canid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dlc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `busmirroring` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_busmirroring_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Busmirroring, "busmirroring", FIELDS, input)
}
