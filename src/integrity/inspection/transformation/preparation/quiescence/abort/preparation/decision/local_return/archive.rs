//! Immutable local metadata archive planning. No files move in this phase.
use super::*;
pub mod execution;
const ARCHIVE_DOMAIN: &str = "keyloom:abort-return-archive-plan:v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePlan {
    version: u32,
    intent: Intent,
    directory: PathBuf,
    entries: Vec<Entry>,
    proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    source: FilePin,
    name: String,
}
#[derive(Serialize)]
pub struct Summary {
    pub result: &'static str,
    pub plan_sha384: String,
    pub archive_directory: PathBuf,
    pub entries: usize,
    pub files_moved: bool,
    pub startup_blocked: bool,
    pub source_admission_restored: bool,
}
fn plan_path(guard: &Path, decision: &str) -> Result<PathBuf> {
    proof_path(guard, decision, "plan")
}
impl ArchivePlan {
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            ARCHIVE_DOMAIN,
            self.version,
            witness::digest(&self.intent)?,
            &self.directory,
            witness::digest(&self.entries)?,
        ))
    }
    fn summary(&self) -> Result<Summary> {
        Ok(Summary {
            result: "local_abort_return_archive_planned_not_admitted",
            plan_sha384: witness::digest(self)?,
            archive_directory: self.directory.clone(),
            entries: self.entries.len(),
            files_moved: false,
            startup_blocked: true,
            source_admission_restored: false,
        })
    }
}
impl Commit {
    pub fn prepare_local_archive_plan(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
    ) -> Result<Summary> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        if serde_json::to_vec(artifact)
            .map_err(|_| "local artifact encoding failed")?
            .len()
            > 1024 * 1024
        {
            return Err("archive artifact declaration exceeds byte bounds");
        }
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("archive plan decision fingerprint differs");
        }
        let mut local = Local::open(self, artifact, signer)?;
        let intent = local
            .existing
            .clone()
            .ok_or("archive planning requires local return preparation")?;
        let target = plan_path(&local.source.source.guard, expected_sha384)?;
        local
            .live
            .read_allowlist
            .as_mut()
            .ok_or("archive allowlist missing")?
            .insert(target.clone());
        let existing: Option<ArchivePlan> = optional(&mut local.live, &target, LOCAL_BOUND)?;
        if let Some(plan) = &existing {
            owned(&local.live, &target)?;
            if plan.proof.node_id != intent.component.node_id
                || plan.version != 1
                || witness::digest(&plan.intent)? != witness::digest(&intent)?
            {
                return Err("archive plan differs from local preparation");
            }
            local
                .context
                .keys(&intent.component.scope)?
                .current
                .verify_current(
                    Purpose::TrustTransition,
                    local.source.current.content.authority_epoch,
                    &plan.frame()?,
                    &plan.proof,
                )?;
            if local.live.captured_bytes(&target, LOCAL_BOUND)? != encoded(plan)? {
                return Err("archive plan is not canonical");
            }
            local.metadata_records.insert(target.clone());
        }
        local.inspect()?;
        let mut metadata = local.inspection.paths(&local.source.source);
        metadata.insert(crate::admission::intent_path(&local.source.source.guard));
        metadata.insert(super::super::super::super::super::receipt_path(
            &local.source.source.guard,
        ));
        metadata.insert(super::super::super::super::super::temporary_path(
            &local.source.source.guard,
        ));
        let mut pins: Vec<_> = local
            .live
            .files
            .iter()
            .filter(|f| metadata.contains(&f.evidence.path))
            .map(pin)
            .collect();
        pins.sort_by(|a, b| a.path.cmp(&b.path));
        let entries: Vec<_> = pins
            .into_iter()
            .enumerate()
            .map(|(i, source)| Entry {
                source,
                name: format!("artifact-{i:03}.json"),
            })
            .collect();
        let directory = local
            .source
            .source
            .guard
            .parent()
            .ok_or("invalid archive parent")?
            .join(format!(
                ".keyloom-return-{}-{}.archive",
                self.fingerprint()?,
                local.source.current.content.binding.instance_id
            ));
        if let Some(plan) = existing {
            if plan.directory != directory
                || witness::digest(&plan.entries)? != witness::digest(&entries)?
            {
                return Err("archive plan source inventory differs");
            }
            local.finish()?;
            return plan.summary();
        }
        let mut plan = ArchivePlan {
            version: 1,
            intent,
            directory,
            entries,
            proof: local.source.current.proof.clone(),
        };
        plan.proof = signer.sign(
            Purpose::TrustTransition,
            local.source.current.content.authority_epoch,
            &plan.frame()?,
        )?;
        let bytes = encoded(&plan)?;
        publish_metadata(&mut local, &target, &bytes, None)?;
        plan.summary()
    }
}
