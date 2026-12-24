//! DEC Spanning Tree Protocol (DEC STP) (`decstp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `decstp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `decstp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bpdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rootprio",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rootmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "rootcost",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bridgeprio",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bridgemac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "portid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgage",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "maxage",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hellotime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fwddelay",
        kind: FieldKind::U8,
    },
];

/// Parses a `decstp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_decstp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Decstp, "decstp", FIELDS, input)
}
