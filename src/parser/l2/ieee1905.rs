//! IEEE 1905.1a Hybrid Home Networking (`ieee1905`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ieee1905` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ieee1905`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fragid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "relayed",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "almac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "macaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "discovery",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "vendoroui",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ieee1905` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ieee1905_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ieee1905, "ieee1905", FIELDS, input)
}
