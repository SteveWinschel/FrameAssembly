//! GPRS Network Service (`gprsns`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gprsns` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gprsns`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "unitdata",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsreset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsresetack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsblock",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsblockack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsunblock",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsunblockack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsstatus",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nsaliveack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sductrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bvci",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nsei",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
];

/// Parses a `gprsns` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gprsns_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gprsns, "gprsns", FIELDS, input)
}
