//! Licklider Transmission Protocol (LTP) (`ltp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ltp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ltp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "segtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "originator",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrexts",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "trlexts",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hexdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ltp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ltp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ltp, "ltp", FIELDS, input)
}
