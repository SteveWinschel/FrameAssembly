//! IP Payload Compression Protocol (IPComp) (`ipcomp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipcomp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipcomp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cpi",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "deflate",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lzs",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lzjh",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "oui",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "compdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Bool,
    },
];

/// Parses a `ipcomp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipcomp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipcomp, "ipcomp", FIELDS, input)
}
