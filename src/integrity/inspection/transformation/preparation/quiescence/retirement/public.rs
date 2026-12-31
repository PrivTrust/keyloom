//! Public authority verification. No source, capture or output path is opened.
use super::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PinnedRole {
    Original,
    Successor,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub result: &'static str,
    pub certificate_sha384: String,
    pub component: Component,
    pub pinned_role: PinnedRole,
    pub retirement_receipts_verified: usize,
    pub actual_sources_inspected: bool,
    pub root_custody_established: bool,
    pub successor_activated: bool,
}
impl Certificate {
    pub fn check_public(
        &self,
        expected: &str,
        locally_pinned: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
        pinned_role: PinnedRole,
    ) -> Result<PublicVerification> {
        if self.version != VERSION
            || !staging::canonical_hash(expected)
            || self.fingerprint()? != expected
        {
            return Err("public retirement certificate differs from recorded fingerprint");
        }
        encoded(self)?;
        let quiescence = &self.permit.draft.quiescence;
        let prepared = &quiescence.permit.draft.prepared;
        let transformation = &prepared.draft.permit;
        let capture = &transformation.plan.capture;
        let context = capture.plan.context()?;
        let local = context.keys(&component.scope)?;
        let trusted = match pinned_role {
            PinnedRole::Original => &local.current,
            PinnedRole::Successor => &local.successor,
        };
        if locally_pinned.scope() != component.scope
            || locally_pinned.trust_digest() != trusted.trust_digest()
            || !locally_pinned.node_ids().contains(&component.node_id)
            || recipient != local.recipient_id
            || !quiescence
                .permit
                .draft
                .sources
                .iter()
                .any(|s| &s.component == component)
        {
            return Err(
                "public retirement certificate differs from independent local trust or recipient",
            );
        }
        capture.plan.witnesses.verify_historical(&context)?;
        capture.authorized(&context)?;
        transformation.authorized(&context)?;
        prepared.authorized(&context)?;
        self.permit.authorized(&context)?;
        self.selection.verify(&self.permit, &context)?;
        let sources = &quiescence.permit.draft.sources;
        if sources.is_empty()
            || sources.len() > 32
            || self.receipts.len() != sources.len()
            || sources.len() != transformation.plan.outputs.len()
            || sources.iter().map(|s| &s.component).collect::<Vec<_>>()
                != transformation
                    .plan
                    .outputs
                    .iter()
                    .map(|o| &o.component)
                    .collect::<Vec<_>>()
            || sources.windows(2).any(|s| s[0].component >= s[1].component)
        {
            return Err("public retirement certificate requires exact complete component coverage");
        }
        let mut authorities = BTreeSet::new();
        for authority in &prepared.draft.evidence.authorities {
            let keys = context.keys(&authority.scope)?;
            if !authorities.insert(&authority.scope)
                || authority.current_sha384 != keys.current.trust_digest()
                || authority.successor_sha384 != keys.successor.trust_digest()
                || authority.recipient_id != keys.recipient_id
                || authority.epoch
                    != capture
                        .plan
                        .witnesses
                        .intent
                        .authority(&authority.scope)?
                        .epoch()
            {
                return Err("public retirement prepared authority differs from its signed scope");
            }
        }
        if authorities.len() != capture.plan.scopes.len() {
            return Err("public retirement omits prepared authority scopes");
        }
        for (source, receipt) in sources.iter().zip(&self.receipts) {
            let kind = match source.component.kind {
                Kind::Service => crate::admission::Kind::Service,
                Kind::LocalAudit => crate::admission::Kind::LocalAudit,
                Kind::Receiver => crate::admission::Kind::Receiver,
            };
            let keys = context.keys(&source.component.scope)?;
            source.before.content.binding.validate(
                kind,
                &source.component.scope,
                source.component.node_id,
            )?;
            source.before.verify(&keys.current, true)?;
            source.before.verify(&keys.successor, false)?;
            source.before.require_active_predecessor()?;
            if !source.guard.is_absolute()
                || source.guard.components().any(|p| {
                    !matches!(
                        p,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )
                })
                || !staging::canonical_hash(&source.before_sha384)
                || source.before.content.trust_sha384 != keys.current.trust_digest()
                || source.before.content.recipient_id != keys.recipient_id
                || !capture
                    .plan
                    .objects
                    .iter()
                    .any(|o| o.source == source.guard && o.sha384 == source.before_sha384)
                || !quiescence.permit.draft.files.iter().any(|p| {
                    p.path == source.guard
                        && p.sha384 == source.before_sha384
                        && p.permission_mask == 0o077
                })
            {
                return Err("public retirement source differs from its captured original binding");
            }
            receipt.verify(&self.permit, source, &context, &self.selection)?;
        }
        Ok(PublicVerification {
            result: "public_retirement_authority_verified_not_activated",
            certificate_sha384: expected.into(),
            component: component.clone(),
            pinned_role,
            retirement_receipts_verified: self.receipts.len(),
            actual_sources_inspected: false,
            root_custody_established: false,
            successor_activated: false,
        })
    }
}
