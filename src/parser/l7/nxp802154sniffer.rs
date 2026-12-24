//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nxp802154sniffer` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nxp802154sniffer`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "snifferid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lqi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wpanbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nxp802154sniffer` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nxp802154sniffer_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(
        Protocol::Nxp802154sniffer,
        "nxp802154sniffer",
        FIELDS,
        input,
    )
}
