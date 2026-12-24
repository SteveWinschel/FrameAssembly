//! IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mmrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mmrp`.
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
        name: "service",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "macaddr",
        kind: FieldKind::Mac,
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
        name: "endmark",
        kind: FieldKind::U16,
    },
];

/// Parses a `mmrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mmrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mmrp, "mmrp", FIELDS, input)
}
