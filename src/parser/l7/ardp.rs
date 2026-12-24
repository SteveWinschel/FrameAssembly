//! AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ardp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ardp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "synflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "eakflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rstflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nulflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ackno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ttlval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fcsbuf",
        kind: FieldKind::U16,
    },
];

/// Parses a `ardp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ardp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ardp, "ardp", FIELDS, input)
}
