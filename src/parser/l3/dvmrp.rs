//! Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dvmrp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dvmrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "probe",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "report",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "prune",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "graft",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "graftack",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "capabilities",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "genid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "group",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "source",
        kind: FieldKind::Ip,
    },
];

/// Parses a `dvmrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dvmrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dvmrp, "dvmrp", FIELDS, input)
}
