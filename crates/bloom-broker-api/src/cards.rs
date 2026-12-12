//! Public card requests. Checkout facts and recipient keys have no Machine RPC.
//! Projections are nominal northbound types; `translation::cards` maps the
//! Signer types explicitly, without coupling this API to Signer internals.
use crate::{OperationId, Token};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPublic {
    pub record_id: Token,
    pub kind: RecordKind,
    pub label: String,
    /// The only site a login is ever released to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub fields: Vec<RecordField>,
    /// Random token regenerated on every save so callers detect replacement.
    pub revision: String,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Person,
    Login,
    /// One named value, such as a tax ID. The agent never reads it.
    Item,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordField {
    GivenName,
    FamilyName,
    BornOn,
    Gender,
    Nationality,
    Email,
    Phone,
    DocumentKind,
    DocumentNumber,
    DocumentCountry,
    DocumentExpiry,
    AddressLine1,
    AddressLine2,
    City,
    Region,
    PostalCode,
    Country,
    Username,
    Password,
    Value,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSaveRequest {
    pub operation_id: OperationId,
    pub record_id: Token,
    pub kind: RecordKind,
    pub label: String,
    /// Required for a login; absent for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordDeleteRequest {
    pub operation_id: OperationId,
    pub record_id: Token,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardPublic {
    pub card_id: Token,
    pub label: String,
    pub brand: String,
    pub last4: String,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardAddRequest {
    pub operation_id: OperationId,
    pub card_id: Token,
    pub label: String,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardDeleteRequest {
    pub operation_id: OperationId,
    pub card_id: Token,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CardOperationState {
    Prepared,
    Consumed,
    Succeeded,
    Failed,
    Cancelled,
    Expired,
    Missing,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardOperationStatus {
    pub operation_id: OperationId,
    pub state: CardOperationState,
}
