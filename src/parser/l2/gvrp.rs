//! IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gvrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gvrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U16,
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
        name: "event",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "joinempty",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "joinin",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "leaveempty",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "leavein",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "leaveall",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "endmark",
        kind: FieldKind::U8,
    },
];

/// Parses a `gvrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gvrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gvrp, "gvrp", FIELDS, input)
}
