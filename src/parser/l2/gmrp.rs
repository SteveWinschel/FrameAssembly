//! IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gmrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gmrp`.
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
        name: "service",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupmac",
        kind: FieldKind::Mac,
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
];

/// Parses a `gmrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gmrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gmrp, "gmrp", FIELDS, input)
}
