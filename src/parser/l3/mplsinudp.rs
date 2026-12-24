//! MPLS-in-UDP Encapsulation (`mplsinudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplsinudp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplsinudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "label",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "label2",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tcval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ttlval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bosval",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "entropyport",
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
        name: "innerproto",
        kind: FieldKind::U8,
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

/// Parses a `mplsinudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplsinudp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplsinudp, "mplsinudp", FIELDS, input)
}
