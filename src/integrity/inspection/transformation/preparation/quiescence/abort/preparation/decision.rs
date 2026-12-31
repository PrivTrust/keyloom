//! Immutable all-source abort decision. Publication does not admit a source.
use super::*;
pub mod local_return;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub version: u32,
    pub permit: Permit,
    pub receipts: Vec<Ready>,
}
#[derive(Serialize)]
pub struct Verification {
    pub version: u32,
    pub result: &'static str,
    pub commit_sha384: String,
    pub original_sources: usize,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub version: u32,
    pub result: &'static str,
    pub commit_sha384: String,
    pub component: Component,
    pub instance_id: String,
    pub original_sources: usize,
    pub source_state_inspected: bool,
    pub root_custody_established: bool,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
impl Commit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, BOUND)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn observed(permit: &Permit, context: &Context, live: &mut Sources) -> Result<Self> {
        let mut receipts = Vec::new();
        for source in &permit.draft.evidence.sources {
            let receipt: Ready =
                captured_optional(live, &ready_path(permit, &source.source.guard))?
                    .ok_or("abort commit requires every durable source ready receipt")?;
            receipt.verify(permit, source, context)?;
            // Inspection already checked the exact primary blocker for newly
            // fenced roots and the retained quiescence intent for other roots.
            receipts.push(receipt);
        }
        let commit = Self {
            version: VERSION,
            permit: permit.clone(),
            receipts,
        };
        commit.verify(context)?;
        encoding(&commit)?;
        Ok(commit)
    }
    fn verify(&self, context: &Context) -> Result<()> {
        if self.version != VERSION
            || self.receipts.is_empty()
            || self.receipts.len() != self.permit.draft.evidence.sources.len()
            || self.permit.draft.evidence.sources.len()
                != self.permit.draft.quiescence.draft.sources.len()
        {
            return Err("abort commit requires exact complete source coverage");
        }
        self.permit.authorized(context)?;
        for ((source, original), ready) in self
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .zip(&self.permit.draft.quiescence.draft.sources)
            .zip(&self.receipts)
        {
            if &source.source != original {
                return Err("abort commit source ordering differs from original graph");
            }
            ready.verify(&self.permit, source, context)?;
        }
        Ok(())
    }
    fn public_context(
        &self,
        locally_pinned: &crate::integrity::Trust,
        component: &Component,
        recipient_id: &str,
    ) -> Result<Context> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        let quiescence = &self.permit.draft.quiescence;
        let prepared = &quiescence.draft.prepared;
        let transformation = &prepared.draft.permit;
        let capture = &transformation.plan.capture;
        let context = capture.plan.context()?;
        let local = context.keys(&component.scope)?;
        if locally_pinned.scope() != component.scope
            || locally_pinned.trust_digest() != local.current.trust_digest()
            || !locally_pinned.node_ids().contains(&component.node_id)
            || recipient_id != local.recipient_id
        {
            return Err(
                "public abort decision differs from locally pinned machine trust or recipient",
            );
        }
        // These verifiers use only signed public artifacts. Fresh inspection
        // and source/output custody are deliberately not inferred from them.
        capture.plan.witnesses.verify_historical(&context)?;
        capture.authorized(&context)?;
        transformation.authorized(&context)?;
        prepared.authorized(&context)?;
        quiescence.authorized(&context)?;
        let history = Inspection::new(
            self.permit.draft.previous.as_deref(),
            Some(&self.permit),
            quiescence,
            &context,
        )?;
        self.verify(&context)?;
        if quiescence.draft.sources.is_empty()
            || quiescence.draft.sources.len() > 32
            || quiescence
                .draft
                .sources
                .iter()
                .map(|s| &s.component)
                .collect::<Vec<_>>()
                != transformation
                    .plan
                    .outputs
                    .iter()
                    .map(|o| &o.component)
                    .collect::<Vec<_>>()
            || self
                .permit
                .draft
                .evidence
                .positions
                .iter()
                .map(|p| &p.component)
                .collect::<Vec<_>>()
                != quiescence
                    .draft
                    .sources
                    .iter()
                    .map(|s| &s.component)
                    .collect::<Vec<_>>()
        {
            return Err("public abort decision omits or reorders the original component graph");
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
                return Err("public prepared graph differs from the original authority set");
            }
        }
        let operation = quiescence.fingerprint()?;
        for state in &self.permit.draft.evidence.sources {
            let source = &state.source;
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
            if source.before.content.trust_sha384 != keys.current.trust_digest()
                || source.before.content.recipient_id != keys.recipient_id
                || !capture
                    .plan
                    .objects
                    .iter()
                    .any(|o| o.source == source.guard && o.sha384 == source.before_sha384)
                || [&state.guard_sha384]
                    .into_iter()
                    .chain(state.intent_sha384.iter())
                    .chain(state.receipt_sha384.iter())
                    .chain(state.temporary_sha384.iter())
                    .any(|hash| !staging::canonical_hash(hash))
            {
                return Err("public abort source differs from its captured original binding");
            }
            if state.current == source.before {
                if state.guard_sha384 != source.before_sha384 || state.receipt_sha384.is_some() {
                    return Err("public original source has an inconsistent guard or receipt");
                }
            } else {
                super::super::super::verify_after(source, &operation, &state.current, &context)?;
                if state.guard_sha384 != crate::identity::fingerprint(&state.current.encode()?)
                    || state.intent_sha384.is_none()
                    || state.temporary_sha384.is_some()
                {
                    return Err("public quiesced source lacks its exact original fencing evidence");
                }
            }
        }
        if self
            .permit
            .draft
            .evidence
            .positions
            .iter()
            .any(|p| !staging::canonical_hash(&p.content_sha384))
        {
            return Err("public abort position digest is invalid");
        }
        let mut raft_nodes = BTreeSet::new();
        for node in &self.permit.draft.evidence.raft {
            let keys = context.keys(&node.scope)?;
            let service = Component {
                kind: Kind::Service,
                scope: node.scope.clone(),
                node_id: node.node_id,
            };
            if !raft_nodes.insert((&node.scope, node.node_id))
                || !self
                    .permit
                    .draft
                    .evidence
                    .sources
                    .iter()
                    .any(|s| s.source.component == service)
                || node.trust_sha384 != keys.current.trust_digest()
                || !staging::canonical_hash(&node.manifest_sha384)
                || node.applied_index > node.commit_index
                || node.commit_index > node.last_index
                || node.applied_term > node.hard_term
                || ((node.applied_index == 0) != (node.applied_term == 0))
                || !(staging::canonical_hash(&node.identity_policy)
                    || (node.identity_policy.is_empty() && node.applied_index == 0))
                || !(staging::canonical_hash(&node.logical_digest)
                    || (node.logical_digest.is_empty() && node.applied_index == 0))
            {
                return Err("public abort decision contains an invalid or duplicate Raft position");
            }
        }
        history.minimum_positions(
            &self.permit.draft.evidence.positions,
            &self.permit.draft.evidence.raft,
        )?;
        Ok(context)
    }
    /// Verify a complete public decision against independently provisioned local
    /// trust. No source, staging, configuration or remote-node file is opened.
    /// This result supplies no file custody and never changes admission.
    pub fn check_public(
        &self,
        expected_sha384: &str,
        locally_pinned: &crate::integrity::Trust,
        component: &Component,
        recipient_id: &str,
    ) -> Result<PublicVerification> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("public abort decision differs from recorded fingerprint");
        }
        self.public_context(locally_pinned, component, recipient_id)?;
        let source = self
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| &s.source.component == component)
            .ok_or("public abort decision does not contain this local component")?;
        Ok(PublicVerification {
            version: VERSION,
            result: "verified_public_abort_decision_not_restored",
            commit_sha384: self.fingerprint()?,
            component: component.clone(),
            instance_id: source.current.content.binding.instance_id.clone(),
            original_sources: self.receipts.len(),
            source_state_inspected: false,
            root_custody_established: false,
            source_admission_restored: false,
            successor_activated: false,
        })
    }
    /// Holds the complete source and staged-output graph while publishing the
    /// single deterministic receipt set. A retry never replaces conflicting
    /// bytes and does not require renewing a previously durable decision.
    pub fn finish(original: &Installation, permit: Permit, path: &Path) -> Result<Self> {
        let directory = Directory::open(path.parent().ok_or("invalid abort commit parent")?)?;
        let path = directory
            .binding
            .path
            .join(path.file_name().ok_or("invalid abort commit filename")?);
        with_preparation(&permit, original, |context, live| {
            if permit.draft.evidence.files.iter().any(|f| f.path == path)
                || permit
                    .draft
                    .evidence
                    .directories
                    .iter()
                    .any(|d| path.starts_with(&d.path))
                || path.starts_with(
                    &permit
                        .draft
                        .quiescence
                        .draft
                        .prepared
                        .draft
                        .permit
                        .plan
                        .capture
                        .plan
                        .root,
                )
                || permit
                    .draft
                    .quiescence
                    .draft
                    .prepared
                    .draft
                    .evidence
                    .components
                    .iter()
                    .any(|c| path.starts_with(&c.directory.path))
            {
                return Err("abort commit must be outside source and successor roots");
            }
            let commit = Self::observed(&permit, context, live)?;
            let bytes = encoding(&commit)?;
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    let existing = live.read(&path, BOUND)?;
                    owned(live, &path)?;
                    if existing != bytes {
                        return Err("existing abort commit conflicts with exact ready decision");
                    }
                    File::open(&path)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| "abort commit synchronization uncertain")?;
                    directory
                        .file
                        .sync_all()
                        .map_err(|_| "abort commit directory synchronization uncertain")?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    finish_live(live)?;
                    // Every source already durably signed this exact ready set
                    // within its authorization window. Packaging that complete
                    // decision does not renew authority or require a new clock.
                    directory.write(&path, &bytes)?;
                    added(live, &path, &bytes)?;
                }
                Err(_) => return Err("abort commit path unavailable"),
            }
            directory.check()?;
            finish_live(live)?;
            Ok(commit)
        })
    }
    pub fn check_prepared(
        &self,
        original: &Installation,
        expected_sha384: &str,
    ) -> Result<Verification> {
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("abort commit differs from recorded fingerprint");
        }
        with_preparation(&self.permit, original, |context, live| {
            self.verify(context)?;
            if Self::observed(&self.permit, context, live)?.fingerprint()? != self.fingerprint()? {
                return Err("abort commit differs from actual durable ready receipts");
            }
            Ok(Verification {
                version: VERSION,
                result: "abort_committed_not_restored",
                commit_sha384: self.fingerprint()?,
                original_sources: self.receipts.len(),
                source_admission_restored: false,
                successor_activated: false,
            })
        })
    }
}
