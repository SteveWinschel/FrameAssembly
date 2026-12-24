//! MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mndp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mndp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ttlval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "identity",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "versionstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "platform",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uptime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "softid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "board",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "iface",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ipv6addr",
        kind: FieldKind::Ipv6,
    },
];

/// Parses a `mndp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mndp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mndp, "mndp", FIELDS, input)
}
