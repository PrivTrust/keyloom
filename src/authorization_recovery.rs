//! Public recovery intent and durable receipt formats. Neither contains a
//! credential or share; private session authorization is managed separately.
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub session_id: String,
    pub intent_sha384: String,
    pub policy_sha384: String,
    pub hierarchy_generation: u64,
    pub completed_at: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub intent_sha384: String,
    pub policy_sha384: String,
    pub verification_keys: Vec<(String, String)>,
}
