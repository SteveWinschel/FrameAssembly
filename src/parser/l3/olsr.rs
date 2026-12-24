//! Optimized Link State Routing Protocol (OLSR) (`olsr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `olsr` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `olsr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pktseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hello",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tcmsg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "mid",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hna",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "vtime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "origaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "hopttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgseq",
        kind: FieldKind::U16,
    },
];

/// Parses a `olsr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_olsr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Olsr, "olsr", FIELDS, input)
}
