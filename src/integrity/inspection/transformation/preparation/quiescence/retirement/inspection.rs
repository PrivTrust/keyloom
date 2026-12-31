//! Exact permitted-change inspection; ordinary quiescence remains strict.
use super::*;
use std::os::unix::ffi::OsStrExt;
fn namespaces(source: &Source, retained: &BTreeSet<PathBuf>) -> Result<()> {
    let root = Directory::open(
        source
            .guard
            .parent()
            .ok_or("invalid retirement source parent")?,
    )?;
    let mut prefix = source
        .guard
        .file_stem()
        .ok_or("invalid retirement source name")?
        .as_bytes()
        .to_vec();
    let mut abort = prefix.clone();
    abort.extend_from_slice(b".abort");
    let mut returns = prefix.clone();
    returns.extend_from_slice(b".return-");
    prefix.extend_from_slice(b".retirement");
    let allowed: BTreeSet<_> = [
        marker_path(&source.guard),
        retired_receipt_path(&source.guard),
    ]
    .into_iter()
    .map(|p| {
        p.file_name()
            .map(|n| n.as_bytes().to_vec())
            .ok_or("invalid retirement filename")
    })
    .collect::<Result<_>>()?;
    for (count, entry) in std::fs::read_dir(&root.binding.path)
        .map_err(|_| "retirement source inventory unavailable")?
        .enumerate()
    {
        if count >= 4096 {
            return Err("retirement source directory entry bound exceeded");
        }
        let name = entry
            .map_err(|_| "retirement source entry unavailable")?
            .file_name();
        if name.as_bytes().starts_with(&abort) {
            return Err("retirement cannot cross an abort boundary");
        }
        if name.as_bytes().starts_with(&returns)
            && !retained.contains(&source.guard.with_file_name(&name))
        {
            return Err("retirement contains unapproved return evidence");
        }
        if name.as_bytes().starts_with(&prefix) && !allowed.contains(name.as_bytes()) {
            return Err("retirement source contains undeclared lifecycle evidence");
        }
    }
    root.check()
}
impl Permit {
    pub(super) fn with_live<T>(
        &self,
        installation: &Installation,
        finish: impl FnOnce(&Context, &mut Sources, &[Source], &mut [Observed]) -> Result<T>,
    ) -> Result<T> {
        q::prepared_graph(
            installation,
            &self.draft.quiescence.permit.draft.prepared,
            |report, context, captured| {
                self.authorized(context)?;
                let sources = q::source_specs(report, captured)?;
                let retained_paths = captured
                    .files
                    .iter()
                    .map(|file| file.evidence.path.clone())
                    .collect::<BTreeSet<_>>();
                if sources != self.draft.quiescence.permit.draft.sources {
                    return Err("retirement original graph differs from authorization");
                }
                let mut live = Sources::new(BTreeSet::new())?;
                live.file_limit = self.draft.files.len() + 3 * sources.len() + 2;
                live.total_limit =
                    MAX_TOTAL_BYTES + 2 * q::LIMIT + 3 * sources.len() as u64 * RECORD_BOUND;
                live.forbid(
                    report
                        .private_references_not_read
                        .iter()
                        .map(|r| r.path.clone()),
                )?;
                live.lock(q::locks(report))?;
                q::sidecars(&mut live, report)?;
                if q::directories(&live)? != self.draft.directories {
                    return Err("retirement source directory custody changed");
                }
                let mut allowed: BTreeSet<_> =
                    self.draft.files.iter().map(|p| p.path.clone()).collect();
                for source in &sources {
                    allowed.extend([
                        source.guard.clone(),
                        marker_path(&source.guard),
                        retired_receipt_path(&source.guard),
                    ]);
                }
                live.read_allowlist = Some(allowed);
                let operation = self.fingerprint()?;
                let mut guards = BTreeMap::new();
                for expected in &self.draft.files {
                    let bytes = live.read_inner(
                        &expected.path,
                        expected.bytes.max(crate::admission::MAX_BYTES),
                        expected.permission_mask,
                        false,
                    )?;
                    let actual = file_pin(
                        live.files
                            .last()
                            .ok_or("retirement input custody missing")?,
                    );
                    if let Some(source) = sources.iter().find(|s| s.guard == expected.path) {
                        owned(&live, &expected.path)?;
                        let guard = Guard::parse(&bytes)?;
                        if bytes != guard.encode()? {
                            return Err("retirement source guard is not canonical");
                        }
                        let before = original(&self.draft, source)?;
                        if guard == before {
                            if actual != *expected {
                                return Err("retirement quiesced guard custody changed");
                            }
                        } else {
                            verify_retired(&self.draft, source, &operation, &guard, context)?;
                            if actual.device != expected.device
                                || actual.uid != expected.uid
                                || actual.permission_mask != expected.permission_mask
                            {
                                return Err("retired guard ownership differs from its source");
                            }
                        }
                        guards.insert(source.component.clone(), guard);
                    } else if actual != *expected {
                        return Err("retirement payload, anchor or quiescence evidence changed");
                    }
                }
                let mut observations = Vec::new();
                for source in &sources {
                    namespaces(source, &retained_paths)?;
                    live.absent(q::temporary_path(&source.guard))?;
                    for suffix in [
                        "return-plan.json",
                        "return-execution.json",
                        "return-complete.json",
                    ] {
                        let path = source.guard.with_extension(suffix);
                        if let Some(retained) = captured
                            .files
                            .iter()
                            .find(|file| file.evidence.path == path)
                        {
                            // The captured admission verifier authenticated this
                            // completed return before the new ceremony. The
                            // approved live-file loop above independently checks
                            // its unchanged custody and exact retirement pin.
                            let actual = live
                                .files
                                .iter()
                                .find(|file| file.evidence.path == path)
                                .ok_or("retirement omits retained return evidence")?;
                            if actual.evidence.bytes != retained.evidence.bytes
                                || actual.evidence.sha384 != retained.evidence.sha384
                            {
                                return Err("retirement changed retained return evidence");
                            }
                        } else {
                            live.absent(path)?;
                        }
                    }
                    let current = guards
                        .remove(&source.component)
                        .ok_or("retirement source guard missing")?;
                    let marker: Option<Marker> =
                        optional(&mut live, &marker_path(&source.guard), RECORD_BOUND)?;
                    if let Some(marker) = &marker {
                        marker.verify(self, source, context)?;
                        if live.captured_bytes(&marker_path(&source.guard), RECORD_BOUND)?
                            != encoded(marker)?
                        {
                            return Err("retirement selection marker is not canonical");
                        }
                    }
                    let receipt: Option<Receipt> = optional(
                        &mut live,
                        &retired_receipt_path(&source.guard),
                        RECORD_BOUND,
                    )?;
                    if let Some(receipt) = &receipt {
                        let selected = marker
                            .as_ref()
                            .ok_or("retirement receipt lacks selection marker")?;
                        receipt.verify(self, source, context, &selected.selection)?;
                        if marker.is_none()
                            || receipt.after != current
                            || live.captured_bytes(
                                &retired_receipt_path(&source.guard),
                                RECORD_BOUND,
                            )? != encoded(receipt)?
                        {
                            return Err("retirement receipt differs from selected actual guard");
                        }
                    }
                    if current.content.phase == Phase::Retired && marker.is_none() {
                        return Err("retired source is missing durable selection evidence");
                    }
                    observations.push(Observed {
                        current,
                        marker,
                        receipt,
                    });
                }
                if observations
                    .iter()
                    .any(|o| o.current.content.phase == Phase::Retired)
                    && observations.iter().any(|o| o.marker.is_none())
                {
                    return Err("retired guard requires every source selection marker");
                }
                let mut selected = None;
                for state in &observations {
                    if let Some(marker) = &state.marker {
                        let fingerprint = marker.selection.fingerprint()?;
                        if selected
                            .as_ref()
                            .is_some_and(|previous| previous != &fingerprint)
                        {
                            return Err("retirement source markers select different decisions");
                        }
                        selected = Some(fingerprint);
                    }
                }
                finish_live(&mut live)?;
                let result = finish(context, &mut live, &sources, &mut observations)?;
                finish_live(&mut live)?;
                if q::directories(&live)? != self.draft.directories {
                    return Err("retirement source directories changed during operation");
                }
                for source in &sources {
                    namespaces(source, &retained_paths)?;
                }
                Ok(result)
            },
        )
    }
    pub fn status(&self, installation: &Installation) -> Result<Status> {
        self.with_live(installation, |_, _, sources, observed| {
            status_for(self, sources, observed)
        })
    }
}
pub(super) fn status_for(
    permit: &Permit,
    sources: &[Source],
    observations: &[Observed],
) -> Result<Status> {
    Ok(Status {
        result: "source_retirement_status_not_activation",
        permit_sha384: permit.fingerprint()?,
        observations: sources
            .iter()
            .zip(observations)
            .map(|(s, o)| Observation {
                component: s.component.clone(),
                selected: o.marker.is_some(),
                retired: o.current.content.phase == Phase::Retired,
                receipt_present: o.receipt.is_some(),
            })
            .collect(),
        selection_started: observations.iter().any(|o| o.marker.is_some()),
        all_sources_selected: observations.iter().all(|o| o.marker.is_some()),
        complete_retirement: observations
            .iter()
            .all(|o| o.current.content.phase == Phase::Retired && o.receipt.is_some()),
        selection_sha384: observations
            .iter()
            .find_map(|o| o.marker.as_ref())
            .map(|m| m.selection.fingerprint())
            .transpose()?,
        successor_activated: false,
    })
}
