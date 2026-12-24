//! iPerf3 Speed Test Control (`iperf3`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iperf3` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iperf3`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cookie",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "teststart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "testrunning",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "testend",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "paramexchg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "createstrm",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "exchgresults",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "displayres",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iperfdone",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "jsonparams",
        kind: FieldKind::Str,
    },
];

/// Parses a `iperf3` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iperf3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iperf3, "iperf3", FIELDS, input)
}
