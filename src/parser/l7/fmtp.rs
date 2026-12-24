//! Flight Message Transfer Protocol (FMTP) (`fmtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fmtp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fmtp`.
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
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hexdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "lengthoverride",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "callsign",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "origin",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dest",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "systemid",
        kind: FieldKind::Str,
    },
];

/// Parses a `fmtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fmtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fmtp, "fmtp", FIELDS, input)
}
