//! IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mvrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mvrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "leaveall",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "numvals",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "firstvid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "event1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "event2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "event3",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "multimsg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "endmark",
        kind: FieldKind::U16,
    },
];

/// Parses a `mvrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mvrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mvrp, "mvrp", FIELDS, input)
}
