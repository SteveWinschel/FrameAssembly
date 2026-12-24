//! RELOAD Framing Protocol (RFC 6940) (`reloadframing`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `reloadframing` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `reloadframing`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frameseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "received",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "overlay",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "configseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hopttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fragflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `reloadframing` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_reloadframing_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Reloadframing, "reloadframing", FIELDS, input)
}
