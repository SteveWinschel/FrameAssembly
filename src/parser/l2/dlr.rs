//! Device Level Ring (`dlr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlr` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dlrport",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sourceip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "seqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ringstate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "precedence",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timeout",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numnodes",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "port1active",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "port2active",
        kind: FieldKind::Bool,
    },
];

/// Parses a `dlr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlr, "dlr", FIELDS, input)
}
