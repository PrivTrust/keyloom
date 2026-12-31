//! Durable selection, terminal guard publication and complete receipt packaging.
use super::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptionPoint {
    SelectionMarker(usize),
    GuardStaged,
    GuardPublished,
    ReceiptPublished,
}
fn interrupted(actual: Option<InterruptionPoint>, expected: InterruptionPoint) -> Result<()> {
    if actual == Some(expected) {
        Err("injected retirement interruption; preserve evidence")
    } else {
        Ok(())
    }
}
fn staged(directory: &Directory, bytes: &[u8]) -> Result<PathBuf> {
    let nonce = crate::crypto::random::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let path = directory
        .binding
        .path
        .join(format!(".retirement-stage-{nonce}.new"));
    directory.write(&path, bytes)?;
    Ok(path)
}
fn publish(target: &Path, bytes: &[u8], first_selection: Option<&Draft>) -> Result<()> {
    let directory = Directory::open(
        target
            .parent()
            .ok_or("invalid retirement publication parent")?,
    )?;
    let temporary = staged(&directory, bytes)?;
    if let Some(draft) = first_selection {
        moment(draft, crate::identity::now())?;
    }
    directory.check()?;
    rustix::fs::renameat_with(
        &directory.file,
        temporary
            .file_name()
            .ok_or("invalid retirement temporary name")?,
        &directory.file,
        target
            .file_name()
            .ok_or("invalid retirement publication name")?,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|_| "retirement publication uncertain; preserve evidence")?;
    directory
        .file
        .sync_all()
        .map_err(|_| "retirement publication durability uncertain")?;
    directory.check()
}
fn synchronize(live: &mut Sources, directories: &[staging::Parent]) -> Result<()> {
    finish_live(live)?;
    for input in &live.files {
        input
            .file
            .sync_all()
            .map_err(|_| "retirement evidence synchronization uncertain")?;
    }
    for expected in directories {
        let directory = Directory::open(&expected.path)?;
        if directory.binding != *expected {
            return Err("retirement source directory custody changed");
        }
        directory
            .file
            .sync_all()
            .map_err(|_| "retirement directory synchronization uncertain")?;
    }
    finish_live(live)
}
impl Permit {
    pub fn apply(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Receipt> {
        self.apply_inner(installation, component, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn apply_with_interruption(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Receipt> {
        self.apply_inner(installation, component, signer, Some(point))
    }
    fn apply_inner(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Receipt> {
        self.with_live(installation, |context, live, sources, observed| {
            let index = sources
                .iter()
                .position(|s| &s.component == component)
                .ok_or("retirement component not authorized")?;
            let keys = context.keys(&component.scope)?;
            if signer.scope() != component.scope
                || signer.node_id() != component.node_id
                || signer.verifier().trust_digest() != keys.current.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("retirement requires this source's original current signer");
            }
            if let Some(receipt) = &observed[index].receipt {
                synchronize(live, &self.draft.directories)?;
                return Ok(receipt.clone());
            }
            let mut selected = observed.iter().any(|o| o.marker.is_some());
            if !selected {
                moment(&self.draft, crate::identity::now())?;
            }
            let selection = if let Some(marker) = observed.iter().find_map(|o| o.marker.as_ref()) {
                marker.selection.clone()
            } else {
                Selection::issue(self, component, signer, context)?
            };
            // Every source is already quiesced. Selection is durable on every
            // root before a single source is allowed to become terminal.
            for (position, source) in sources.iter().enumerate() {
                if observed[position].marker.is_some() {
                    continue;
                }
                let marker = Marker::new(self, source, selection.clone())?;
                let bytes = encoded(&marker)?;
                if bytes.len() as u64 > RECORD_BOUND {
                    return Err("retirement marker exceeds record bound");
                }
                finish_live(live)?;
                publish(
                    &marker_path(&source.guard),
                    &bytes,
                    if selected { None } else { Some(&self.draft) },
                )?;
                added(live, &marker_path(&source.guard), &bytes)?;
                observed[position].marker = Some(marker);
                selected = true;
                finish_live(live)?;
                interrupted(failure, InterruptionPoint::SelectionMarker(position))?;
            }
            if observed.iter().any(|o| o.marker.is_none()) {
                return Err("retirement requires complete durable selection");
            }
            // A retry may observe a rename whose earlier directory sync failed.
            // Make every selection marker durable before any terminal guard.
            synchronize(live, &self.draft.directories)?;
            let source = &sources[index];
            let operation = self.fingerprint()?;
            if observed[index].current.content.phase != Phase::Retired {
                let after = Guard::sign(retired_content(&self.draft, source, &operation)?, signer)?;
                verify_retired(&self.draft, source, &operation, &after, context)?;
                let directory = Directory::open(
                    source
                        .guard
                        .parent()
                        .ok_or("invalid retirement guard parent")?,
                )?;
                let temporary = staged(&directory, &after.encode()?)?;
                interrupted(failure, InterruptionPoint::GuardStaged)?;
                finish_live(live)?;
                directory.replace(&temporary, &source.guard)?;
                let before = live
                    .files
                    .iter()
                    .position(|f| f.evidence.path == source.guard)
                    .ok_or("retirement predecessor custody missing")?;
                live.total = live
                    .total
                    .checked_sub(live.files[before].evidence.bytes)
                    .ok_or("retirement byte accounting failed")?;
                live.files.remove(before);
                added(live, &source.guard, &after.encode()?)?;
                observed[index].current = after;
            }
            finish_live(live)?;
            interrupted(failure, InterruptionPoint::GuardPublished)?;
            let mut receipt = Receipt {
                version: VERSION,
                permit_sha384: operation,
                component: component.clone(),
                before_sha384: crate::identity::fingerprint(
                    &original(&self.draft, source)?.encode()?,
                ),
                after: observed[index].current.clone(),
                proof: source.before.proof.clone(),
                selection_sha384: selection.fingerprint()?,
            };
            receipt.proof = signer.sign(
                Purpose::TrustTransition,
                receipt.after.content.authority_epoch,
                &receipt.frame()?,
            )?;
            receipt.verify(self, source, context, &selection)?;
            let bytes = encoded(&receipt)?;
            if bytes.len() as u64 > RECORD_BOUND {
                return Err("retirement receipt exceeds record bound");
            }
            finish_live(live)?;
            publish(&retired_receipt_path(&source.guard), &bytes, None)?;
            added(live, &retired_receipt_path(&source.guard), &bytes)?;
            observed[index].receipt = Some(receipt.clone());
            synchronize(live, &self.draft.directories)?;
            interrupted(failure, InterruptionPoint::ReceiptPublished)?;
            Ok(receipt)
        })
    }
}
impl Certificate {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, q::LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn observed(
        permit: &Permit,
        sources: &[Source],
        observed: &[Observed],
        context: &Context,
    ) -> Result<Self> {
        if sources.is_empty() || sources.len() != observed.len() {
            return Err("retirement certificate requires complete source coverage");
        }
        let selection = observed
            .iter()
            .find_map(|s| s.marker.as_ref())
            .ok_or("retirement certificate requires every source receipt")?
            .selection
            .clone();
        selection.verify(permit, context)?;
        let mut receipts = Vec::new();
        for (source, state) in sources.iter().zip(observed) {
            let receipt = state
                .receipt
                .as_ref()
                .ok_or("retirement certificate requires every source receipt")?;
            receipt.verify(permit, source, context, &selection)?;
            if state.marker.is_none()
                || state.current != receipt.after
                || state.current.content.phase != Phase::Retired
            {
                return Err("retirement certificate requires every actual retired guard");
            }
            receipts.push(receipt.clone());
        }
        let certificate = Self {
            version: VERSION,
            permit: permit.clone(),
            receipts,
            selection,
        };
        encoded(&certificate)?;
        Ok(certificate)
    }
    pub fn finish(installation: &Installation, permit: Permit, path: &Path) -> Result<Self> {
        let parent = staging::parent(
            path.parent()
                .ok_or("invalid retirement certificate parent")?,
        )?
        .1;
        let path = parent.path.join(
            path.file_name()
                .ok_or("invalid retirement certificate name")?,
        );
        permit.with_live(installation, |context,live,sources,observed| {
            // This is a path-boundary check, not live component admission.
            // The capture is intentionally quarantined and already held by
            // prepared_graph's verified custody session.
            let capture_root = permit.draft.quiescence.permit.draft.prepared.draft.permit.plan.capture.plan.root
                .canonicalize().map_err(|_| "retirement capture location unavailable")?;
            if path.starts_with(&capture_root) || permit.draft.directories.iter().any(|d| path.starts_with(&d.path))
                || permit.draft.quiescence.permit.draft.prepared.draft.evidence.components.iter().any(|c| path.starts_with(&c.directory.path)) {
                return Err("retirement certificate must be outside all source, capture and successor roots");
            }
            let certificate = Self::observed(&permit,sources,observed,context)?;
            live.read_allowlist.as_mut().ok_or("retirement publication allowlist missing")?.insert(path.clone());
            let input: Option<Self> = optional(live,&path,q::LIMIT)?;
            if let Some(existing) = input {
                if existing.fingerprint()? != certificate.fingerprint()?
                    || live.captured_bytes(&path,q::LIMIT)? != encoded(&existing)? {
                    return Err("retirement certificate conflicts with actual durable evidence");
                }
            } else {
                finish_live(live)?;
                publish(&path,&encoded(&certificate)?,None)?;
                added(live,&path,&encoded(&certificate)?)?;
            }
            if staging::parent(&parent.path)?.1 != parent { return Err("retirement certificate parent custody changed"); }
            synchronize(live,&permit.draft.directories)?;
            sync_parent(&path)?;
            Ok(certificate)
        })
    }
    pub fn check(&self, installation: &Installation, expected: &str) -> Result<Status> {
        if self.version != VERSION
            || !staging::canonical_hash(expected)
            || self.fingerprint()? != expected
        {
            return Err("retirement certificate differs from recorded fingerprint");
        }
        self.permit
            .with_live(installation, |context, _, sources, observed| {
                let actual = Self::observed(&self.permit, sources, observed, context)?;
                if actual.fingerprint()? != expected {
                    return Err("retirement certificate differs from actual source guards");
                }
                inspection::status_for(&self.permit, sources, observed)
            })
    }
}
