//! Extreme Discovery Protocol (EDP) (`edp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `edp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `edp`.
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
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sysmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "display",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vlanname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vlantag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "esrpip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "nulltlv",
        kind: FieldKind::Bool,
    },
];

/// Parses a `edp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_edp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Edp, "edp", FIELDS, input)
}
