//! Fresh, domain-separated inspection attestations. These never claim that a
//! source is fenced, that staging exists, or that runtime activation is allowed.
use super::{
    installation::{Installation, InstallationReport},
    *,
};
use crate::integrity::{
    rollover::{ApprovalRole, MAX_TRANSITIONS},
    Identity,
};

const DOMAIN: &str = "keyloom:machine-inspection-witness:v2";
const MAX_PUBLIC_BYTES: u64 = 1024 * 1024;
const MAX_RECEIPTS: usize = 128;
const MAX_LIFETIME: u64 = 3600;
const CLOCK_SKEW: u64 = 30;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub scope: String,
    pub original_anchor_sha384: String,
    pub current_sha384: String,
    pub successor_sha384: String,
    pub current_epoch: u64,
}
impl Authority {
    pub(super) fn epoch(&self) -> u64 {
        self.current_epoch + u64::from(self.current_sha384 != self.successor_sha384)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub version: u32,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub installation_sha384: String,
    pub inspection_sha384: String,
    pub authorities: Vec<Authority>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    InspectedNotFenced,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u32,
    pub phase: Phase,
    pub intent_sha384: String,
    pub scope: String,
    pub epoch: u64,
    pub role: ApprovalRole,
    pub observed_at: u64,
    pub proof: Proof,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessSet {
    pub version: u32,
    pub intent: Intent,
    pub receipts: Vec<Receipt>,
}
#[derive(Serialize)]
pub struct Verification {
    pub version: u32,
    pub result: &'static str,
    pub phase: Phase,
    pub intent_sha384: String,
    pub receipts: usize,
    pub authorities: Vec<Authority>,
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn digest<T: Serialize>(value: &T) -> Result<String> {
    Ok(crate::identity::fingerprint(
        &serde_json::to_vec(value).map_err(|_| "inspection witness encoding failed")?,
    ))
}
pub(super) fn load<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let mut sources = Sources::new(BTreeSet::new())?;
    let result = serde_json::from_slice(&sources.control(path, limit, false)?)
        .map_err(|_| "invalid inspection witness input")?;
    sources.finish()?;
    Ok(result)
}
fn authorities(report: &InstallationReport) -> Vec<Authority> {
    let mut entries = report
        .inspection
        .trusts
        .iter()
        .map(|t| Authority {
            scope: t.scope.clone(),
            original_anchor_sha384: t.original_anchor_sha384.clone(),
            current_sha384: t.current_sha384.clone(),
            successor_sha384: t.successor_sha384.clone(),
            current_epoch: t.epoch,
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| a.scope.cmp(&b.scope));
    entries
}
fn role_order(role: ApprovalRole) -> u8 {
    match role {
        ApprovalRole::PreviousApproval => 0,
        ApprovalRole::SuccessorPossession => 1,
    }
}
impl Intent {
    pub fn load(path: &Path) -> Result<Self> {
        load(path, 32768)
    }
    pub fn create(installation: &Installation, lifetime_seconds: u64) -> Result<Self> {
        if !(60..=MAX_LIFETIME).contains(&lifetime_seconds) {
            return Err("inspection witness lifetime must be 60..3600 seconds");
        }
        installation.inspect_with(|report, _, _| {
            let created_at = crate::identity::now();
            let result = Self {
                version: 2,
                nonce: crate::crypto::random::<32>()?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                created_at,
                expires_at: created_at
                    .checked_add(lifetime_seconds)
                    .ok_or("inspection witness clock exhausted")?,
                installation_sha384: report.installation_sha384.clone(),
                inspection_sha384: digest(&report)?,
                authorities: authorities(&report),
            };
            result.validate_at(created_at)?;
            Ok(result)
        })
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate_at(crate::identity::now())?;
        digest(self)
    }
    pub(super) fn validate_at(&self, now: u64) -> Result<()> {
        if self.version != 2
            || !hex(&self.nonce, 64)
            || self.created_at == 0
            || self.created_at > now.saturating_add(CLOCK_SKEW)
            || !(60..=MAX_LIFETIME).contains(&self.expires_at.saturating_sub(self.created_at))
            || self.expires_at <= now
            || !hex(&self.installation_sha384, 96)
            || !hex(&self.inspection_sha384, 96)
            || self.authorities.is_empty()
            || self.authorities.len() > 16
        {
            return Err("invalid, future or expired inspection witness intent");
        }
        let mut previous = None;
        let mut changed = false;
        for authority in &self.authorities {
            if !crate::profile::identifier(&authority.scope)
                || previous.is_some_and(|p: &str| p >= authority.scope.as_str())
                || authority.current_epoch > MAX_TRANSITIONS as u64
                || authority.epoch() > MAX_TRANSITIONS as u64
                || !hex(&authority.original_anchor_sha384, 96)
                || !hex(&authority.current_sha384, 96)
                || !hex(&authority.successor_sha384, 96)
            {
                return Err("invalid inspection witness authorities");
            }
            changed |= authority.current_sha384 != authority.successor_sha384;
            previous = Some(&authority.scope);
        }
        if !changed {
            return Err("inspection witness intent requires an approved trust change");
        }
        Ok(())
    }
    fn matches(&self, report: &InstallationReport) -> Result<()> {
        self.validate_at(crate::identity::now())?;
        if self.installation_sha384 != report.installation_sha384
            || self.inspection_sha384 != digest(report)?
            || self.authorities != authorities(report)
        {
            return Err("inspection witness inputs changed; create and approve a new intent");
        }
        Ok(())
    }
    pub(super) fn authority(&self, scope: &str) -> Result<&Authority> {
        self.authorities
            .iter()
            .find(|a| a.scope == scope)
            .ok_or("inspection witness scope is not in the intent")
    }
}
fn frame(
    intent_sha384: &str,
    scope: &str,
    epoch: u64,
    role: ApprovalRole,
    observed_at: u64,
) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        DOMAIN,
        2,
        Phase::InspectedNotFenced,
        intent_sha384,
        scope,
        epoch,
        role,
        observed_at,
    ))
    .map_err(|_| "inspection witness frame unavailable")
}
impl Receipt {
    pub fn load(path: &Path) -> Result<Self> {
        load(path, 32768)
    }
    pub fn issue(
        installation: &Installation,
        intent: &Intent,
        signer: &Identity,
        role: ApprovalRole,
    ) -> Result<Self> {
        installation.inspect_with(|report, context, _| {
            intent.matches(&report)?;
            let authority = intent.authority(signer.scope())?;
            let keys = context.keys(signer.scope())?;
            let trust = match role {
                ApprovalRole::PreviousApproval => &keys.current,
                ApprovalRole::SuccessorPossession => &keys.successor,
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err(
                    "inspection witness signer configuration differs from the intended authority",
                );
            }
            let observed_at = crate::identity::now();
            let intent_sha384 = intent.fingerprint()?;
            let proof = signer.sign(
                Purpose::TrustTransition,
                authority.epoch(),
                &frame(
                    &intent_sha384,
                    signer.scope(),
                    authority.epoch(),
                    role,
                    observed_at,
                )?,
            )?;
            let result = Self {
                version: 2,
                phase: Phase::InspectedNotFenced,
                intent_sha384,
                scope: signer.scope().into(),
                epoch: authority.epoch(),
                role,
                observed_at,
                proof,
            };
            result.verify(intent, context, crate::identity::now())?;
            Ok(result)
        })
    }
    fn verify(&self, intent: &Intent, context: &Context, now: u64) -> Result<()> {
        intent.validate_at(now)?;
        let authority = intent.authority(&self.scope)?;
        if self.version != 2
            || self.phase != Phase::InspectedNotFenced
            || self.intent_sha384 != digest(intent)?
            || self.epoch != authority.epoch()
            || self.observed_at == 0
            || self.observed_at < intent.created_at.saturating_sub(CLOCK_SKEW)
            || self.observed_at >= intent.expires_at
            || self.observed_at > now.saturating_add(CLOCK_SKEW)
        {
            return Err("inspection witness receipt does not match the current intent");
        }
        let keys = context.keys(&self.scope)?;
        let trust = match self.role {
            ApprovalRole::PreviousApproval => &keys.current,
            ApprovalRole::SuccessorPossession => &keys.successor,
        };
        let message = frame(
            &self.intent_sha384,
            &self.scope,
            self.epoch,
            self.role,
            self.observed_at,
        )?;
        trust.verify_current(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
        // A retiring signer must remain inspectable within the approved
        // successor's historical epoch boundary.
        if self.role == ApprovalRole::PreviousApproval {
            keys.successor
                .verify(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
        }
        Ok(())
    }
}
impl WitnessSet {
    /// Verify a signed historical witness set against an already verified
    /// context. This neither inspects current files nor supplies a fresh
    /// witness for another operation.
    pub(super) fn verify_historical(&self, context: &Context) -> Result<()> {
        self.intent.validate_at(self.intent.created_at)?;
        if self.version != 2
            || self.receipts.is_empty()
            || self.receipts.len() > MAX_RECEIPTS
            || self.intent.created_at > crate::identity::now().saturating_add(CLOCK_SKEW)
            || serde_json::to_vec(self)
                .map_err(|_| "historical witness encoding failed")?
                .len() as u64
                > MAX_PUBLIC_BYTES
        {
            return Err("invalid historical inspection witness set");
        }
        let mut seen = BTreeSet::new();
        for receipt in &self.receipts {
            if receipt.observed_at > crate::identity::now().saturating_add(CLOCK_SKEW) {
                return Err("historical inspection witness is in the future");
            }
            receipt.verify(&self.intent, context, receipt.observed_at)?;
            if !seen.insert((
                receipt.scope.clone(),
                role_order(receipt.role),
                receipt.proof.node_id,
            )) {
                return Err("duplicate historical inspection witness signer or role");
            }
        }
        for authority in &self.intent.authorities {
            let keys = context.keys(&authority.scope)?;
            for (role, trust) in [
                (ApprovalRole::PreviousApproval, &keys.current),
                (ApprovalRole::SuccessorPossession, &keys.successor),
            ] {
                for node in trust.node_ids() {
                    if !seen.contains(&(authority.scope.clone(), role_order(role), node)) {
                        return Err(
                            "historical witness set lacks the exact current and successor rosters",
                        );
                    }
                }
            }
        }
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Self> {
        load(path, MAX_PUBLIC_BYTES)
    }
    pub fn collect(
        installation: &Installation,
        intent: Intent,
        mut receipts: Vec<Receipt>,
    ) -> Result<Self> {
        if receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
            return Err("inspection witness receipt count invalid");
        }
        receipts.sort_by(|a, b| {
            (&a.scope, role_order(a.role), a.proof.node_id).cmp(&(
                &b.scope,
                role_order(b.role),
                b.proof.node_id,
            ))
        });
        let result = Self {
            version: 2,
            intent,
            receipts,
        };
        if serde_json::to_vec(&result)
            .map_err(|_| "inspection witness encoding failed")?
            .len() as u64
            > MAX_PUBLIC_BYTES
        {
            return Err("inspection witness set exceeds byte bounds");
        }
        result.verify(installation)?;
        Ok(result)
    }
    pub fn verify(&self, installation: &Installation) -> Result<Verification> {
        installation.inspect_with(|report, context, _| self.verify_locked(&report, context))
    }
    /// Use only inside the current locked inspection callback. Imported reports
    /// cannot establish file custody or authorize another operation.
    pub(super) fn verify_locked(
        &self,
        report: &InstallationReport,
        context: &Context,
    ) -> Result<Verification> {
        if self.version != 2 || self.receipts.is_empty() || self.receipts.len() > MAX_RECEIPTS {
            return Err("invalid inspection witness set");
        }
        self.intent.matches(report)?;
        let now = crate::identity::now();
        let mut seen = BTreeSet::new();
        for receipt in &self.receipts {
            receipt.verify(&self.intent, context, now)?;
            if !seen.insert((
                receipt.scope.clone(),
                role_order(receipt.role),
                receipt.proof.node_id,
            )) {
                return Err("duplicate inspection witness signer or role");
            }
        }
        for authority in &self.intent.authorities {
            let keys = context.keys(&authority.scope)?;
            for (role, trust) in [
                (ApprovalRole::PreviousApproval, &keys.current),
                (ApprovalRole::SuccessorPossession, &keys.successor),
            ] {
                for node in trust.node_ids() {
                    if !seen.contains(&(authority.scope.clone(), role_order(role), node)) {
                        return Err(
                            "inspection witness set lacks the exact current and successor rosters",
                        );
                    }
                }
            }
        }
        self.intent.validate_at(crate::identity::now())?;
        Ok(Verification {
            version: 2,
            result: "verified_inspection_witnesses_not_prepared",
            phase: Phase::InspectedNotFenced,
            intent_sha384: digest(&self.intent)?,
            receipts: self.receipts.len(),
            authorities: self.intent.authorities.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn intent() -> Intent {
        Intent {
            version: 2,
            nonce: "a".repeat(64),
            created_at: 100,
            expires_at: 200,
            installation_sha384: "b".repeat(96),
            inspection_sha384: "c".repeat(96),
            authorities: vec![Authority {
                scope: "scope".into(),
                original_anchor_sha384: "d".repeat(96),
                current_sha384: "e".repeat(96),
                successor_sha384: "f".repeat(96),
                current_epoch: 0,
            }],
        }
    }
    #[test]
    fn witness_intent_clocks_bounds_and_authority_shapes_are_explicit() {
        let original = intent();
        assert!(original.validate_at(100).is_ok());
        assert!(original.validate_at(199).is_ok());
        assert!(original.validate_at(200).is_err());
        assert!(original.validate_at(69).is_err());
        assert!(original.validate_at(70).is_ok());
        let mutations: [fn(&mut Intent); 10] = [
            |i| i.version = 3,
            |i| i.nonce = "A".repeat(64),
            |i| i.created_at = 0,
            |i| i.expires_at = i.created_at + 59,
            |i| i.expires_at = i.created_at + MAX_LIFETIME + 1,
            |i| i.expires_at = i.created_at - 1,
            |i| i.installation_sha384 = "b".repeat(95),
            |i| i.inspection_sha384 = "C".repeat(96),
            |i| i.authorities.clear(),
            |i| i.authorities[0].current_epoch = u64::MAX,
        ];
        for mutate in mutations {
            let mut value = original.clone();
            mutate(&mut value);
            assert!(value.validate_at(150).is_err());
        }
        let mut unchanged = original.clone();
        unchanged.authorities[0].successor_sha384 = unchanged.authorities[0].current_sha384.clone();
        assert!(unchanged.validate_at(150).is_err());
        let mut duplicate = original.clone();
        duplicate.authorities.push(duplicate.authorities[0].clone());
        assert!(duplicate.validate_at(150).is_err());
        assert!(serde_json::from_str::<Phase>("\"staged-and-fenced\"").is_err());
    }
    #[test]
    fn historical_witness_proofs_do_not_renew_fresh_inspection_authority() {
        let old = Identity::test_cluster("scope", &[1]).remove(0);
        let next = Identity::test_cluster("scope", &[2]).remove(0);
        let mut keys = old
            .verifier()
            .trusted
            .values()
            .map(|k| k.metadata.clone())
            .collect::<Vec<_>>();
        for key in &mut keys {
            key.active = false;
            key.bounds.insert(
                Purpose::TrustTransition,
                crate::integrity::VersionRange {
                    from: 0,
                    through: Some(1),
                },
            );
        }
        keys.extend(next.verifier().trusted.values().map(|k| k.metadata.clone()));
        let successor = Trust::from_document(
            "scope",
            crate::integrity::TrustedKeys {
                version: 1,
                scope: "scope".into(),
                keys,
            },
        )
        .unwrap();
        let context = Context {
            scopes: BTreeMap::from([(
                "scope".into(),
                ScopeKeys {
                    current: old.verifier().clone(),
                    successor: successor.clone(),
                    recipient_id: old.audit_recipient().id().into(),
                },
            )]),
            expectations: Default::default(),
            original_epoch_inventory: false,
        };
        let mut intent = intent();
        intent.authorities[0].current_sha384 = old.verifier().trust_digest().into();
        intent.authorities[0].successor_sha384 = successor.trust_digest().into();
        let mut receipts = Vec::new();
        for (signer, role) in [
            (&old, ApprovalRole::PreviousApproval),
            (&next, ApprovalRole::SuccessorPossession),
        ] {
            let message = frame(&digest(&intent).unwrap(), "scope", 1, role, 150).unwrap();
            receipts.push(Receipt {
                version: 2,
                phase: Phase::InspectedNotFenced,
                intent_sha384: digest(&intent).unwrap(),
                scope: "scope".into(),
                epoch: 1,
                role,
                observed_at: 150,
                proof: signer.sign(Purpose::TrustTransition, 1, &message).unwrap(),
            });
        }
        let set = WitnessSet {
            version: 2,
            intent,
            receipts,
        };
        assert!(set.intent.validate_at(crate::identity::now()).is_err());
        assert!(set.receipts[0]
            .verify(&set.intent, &context, crate::identity::now())
            .is_err());
        set.verify_historical(&context).unwrap();
        let mut partial = set.clone();
        partial.receipts.pop();
        assert!(partial.verify_historical(&context).is_err());
        let mut duplicate = set.clone();
        duplicate.receipts.push(duplicate.receipts[0].clone());
        assert!(duplicate.verify_historical(&context).is_err());
        let mut substituted = set.clone();
        substituted.receipts[0].proof = old
            .sign(Purpose::TrustTransition, 1, b"different-purpose-domain")
            .unwrap();
        assert!(substituted.verify_historical(&context).is_err());
    }
}
