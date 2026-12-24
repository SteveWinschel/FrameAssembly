//! IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `etag` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `etag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "epcp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "edei",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ingressecidbase",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "grp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ecidbase",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ingressecidext",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ecidext",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innerethertype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innersrcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerdstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innersport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdport",
        kind: FieldKind::U16,
    },
];

/// Parses a `etag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_etag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Etag, "etag", FIELDS, input)
}
