//! Cisco VN-Tag (IEEE 802.1Qbh) (`vntag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vntag` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vntag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dir",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pointer",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dstvif",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "looped",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcvif",
        kind: FieldKind::U16,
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

/// Parses a `vntag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vntag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vntag, "vntag", FIELDS, input)
}
