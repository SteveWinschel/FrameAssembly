//! Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `steamihsdiscovery` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `steamihsdiscovery`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "signature",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "instanceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "osname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "connectport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "steamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `steamihsdiscovery` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_steamihsdiscovery_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(
        Protocol::Steamihsdiscovery,
        "steamihsdiscovery",
        FIELDS,
        input,
    )
}
