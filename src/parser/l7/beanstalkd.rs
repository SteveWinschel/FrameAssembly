//! Beanstalkd Work Queue Protocol (`beanstalkd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `beanstalkd` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `beanstalkd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tube",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "delay",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ttr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "jobid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `beanstalkd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_beanstalkd_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Beanstalkd, "beanstalkd", FIELDS, input)
}
