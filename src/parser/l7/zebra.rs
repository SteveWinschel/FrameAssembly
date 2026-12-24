//! Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zebra` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zebra`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "zapiver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zapimarker",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zapicmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vrfid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "routetype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "routeflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "prefix4",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "prefixlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nexthop4",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "ifindex",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ifname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "metric",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "distance",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zapilen",
        kind: FieldKind::U16,
    },
];

/// Parses a `zebra` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zebra_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zebra, "zebra", FIELDS, input)
}
