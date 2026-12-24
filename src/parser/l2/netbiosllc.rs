//! NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `netbiosllc` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `netbiosllc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nblen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "delim",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nbcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata2",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nbxmit",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nbrsp",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "destname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "srcname",
        kind: FieldKind::Str,
    },
];

/// Parses a `netbiosllc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_netbiosllc_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Netbiosllc, "netbiosllc", FIELDS, input)
}
