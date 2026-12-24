//! DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ncsi` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ncsi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mcid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrrev",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "instanceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmdtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkgid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "respcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reasoncode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clearstate",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "getver",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "getcap",
        kind: FieldKind::Bool,
    },
];

/// Parses a `ncsi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ncsi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ncsi, "ncsi", FIELDS, input)
}
