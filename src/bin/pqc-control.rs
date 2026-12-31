//! Host-side operator client; deliberately absent from the production image.
#![deny(unsafe_code)]
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use pqc_service::{
    crypto, platform,
    shamir::{self, Share},
    store::Store,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[path = "pqc-control/backup.rs"]
mod backup;
#[path = "pqc-control/learner.rs"]
mod learner;
#[derive(Deserialize)]
struct Config {
    operator_socket: PathBuf,
    #[serde(default)]
    operator_token_file: Option<PathBuf>,
}
fn secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "secret file unavailable")?;
    let m = file.metadata().map_err(|_| "secret file unavailable")?;
    if !m.is_file() || m.len() > 16384 || m.permissions().mode() & 0o077 != 0 {
        return Err("secret file must be regular, <=16384 bytes, and mode 0600 or 0400");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| "secret read failed")?;
    if bytes.len() > 16384 {
        return Err("secret file too large");
    }
    Ok(bytes)
}
fn sync_parent(path: &Path) -> Result<(), &'static str> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| "private output directory sync failed")
}
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    write_private_using(
        path,
        bytes,
        |file, bytes| file.write_all(bytes).and_then(|_| file.sync_all()),
        sync_parent,
    )
}
fn write_private_using(
    path: &Path,
    bytes: &[u8],
    persist: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    sync_directory: impl FnOnce(&Path) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "refusing existing or unavailable output file")?;
    // A failed write or sync leaves uncertain evidence. Never turn that into an
    // absent output that a later attempt could silently replace.
    if persist(&mut file, bytes).is_err() || sync_directory(path).is_err() {
        return Err("private output write or sync failed; preserve output for investigation");
    }
    Ok(())
}
async fn exchange(
    socket: &Path,
    method: &str,
    route: &str,
    payload: &[u8],
    authorization: Option<&str>,
) -> Result<(hyper::StatusCode, Zeroizing<Vec<u8>>), &'static str> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|_| "operator socket unavailable")?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "operator connection failed")?;
    let connection = tokio::spawn(connection);
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/v1/system/{route}"))
        .header("host", "localhost")
        .header("content-type", "application/json");
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let request = request
        .body(Full::new(Bytes::copy_from_slice(payload)))
        .map_err(|_| "request construction failed")?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| "operator request failed")?;
    let status = response.status();
    let response_limit = if matches!(
        route,
        "cluster/membership/enrollment" | "cluster/membership/refresh"
    ) {
        pqc_service::cluster::provisioning::MAX_BUNDLE_BYTES
    } else if route == "backup/export" {
        pqc_service::backup::MAX_BYTES
    } else if route == "cluster/membership/activation" {
        4 * 1024 * 1024
    } else if route.starts_with("cluster/membership/") {
        270_336
    } else {
        16_384
    };
    let bytes = http_body_util::Limited::new(response.into_body(), response_limit)
        .collect()
        .await
        .map_err(|_| "operator response failed")?
        .to_bytes();
    let body = Zeroizing::new(bytes.to_vec());
    connection.abort();
    Ok((status, body))
}
fn recovery_command(args: &[String]) -> Result<bool, &'static str> {
    let command = args[0].as_str();
    if !command.starts_with("recovery-") {
        return Ok(false);
    }
    let valid = match command {
        "recovery-plan" => args.len() == 2,
        "recovery-status" => matches!(args.len(), 2 | 3),
        "recovery-start" => args.len() == 4,
        "recovery-share" => args.len() == 5,
        "recovery-commit" | "recovery-cancel" => args.len() == 4,
        _ => false,
    };
    if !valid {
        return Err("usage: recovery-plan CONFIG | recovery-status CONFIG [SESSION_ID] | recovery-start CONFIG INTENT_SHA384 NEW_GRANT_FILE | recovery-share CONFIG SESSION_ID INTENT_SHA384 SHARE_FILE | recovery-commit|recovery-cancel CONFIG SESSION_ID GRANT_FILE");
    }
    let valid_hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if command == "recovery-start" && !valid_hex(&args[2], 96) {
        return Err("invalid recovery intent digest");
    }
    if args.len() >= 3
        && !matches!(command, "recovery-start" | "recovery-plan")
        && !valid_hex(&args[2], 32)
    {
        return Err("invalid recovery session id");
    }
    if command == "recovery-share" && !valid_hex(&args[3], 96) {
        return Err("invalid recovery intent digest");
    }
    let config: Config =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| "configuration unavailable")?)
            .map_err(|_| "invalid operator configuration")?;
    let mut authorization = None;
    let mut grant_output = None;
    let (method, route, payload) = match command {
        "recovery-plan" => ("GET", "recovery/plan".into(), Zeroizing::new(Vec::new())),
        "recovery-status" => (
            "GET",
            if args.len() == 3 {
                format!("recovery/status?session_id={}", args[2])
            } else {
                "recovery/status".into()
            },
            Zeroizing::new(Vec::new()),
        ),
        "recovery-start" => {
            let path = Path::new(&args[3]);
            if std::fs::symlink_metadata(path).is_ok() {
                return Err("recovery grant output must not exist");
            }
            grant_output = Some(path);
            (
                "POST",
                "recovery/start".into(),
                Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"intent_sha384":args[2]}))
                        .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "recovery-share" => {
            let share = read_share(Path::new(&args[4]))?;
            let encoded = share.encode();
            #[derive(Serialize)]
            struct Body<'a> {
                session_id: &'a str,
                intent_sha384: &'a str,
                share: &'a str,
            }
            (
                "POST",
                "recovery/share".into(),
                Zeroizing::new(
                    serde_json::to_vec(&Body {
                        session_id: &args[2],
                        intent_sha384: &args[3],
                        share: &encoded,
                    })
                    .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        _ => {
            let token = secret(Path::new(&args[3]))?;
            let token = std::str::from_utf8(&token).map_err(|_| "invalid recovery grant")?;
            if !valid_hex(token, 64) {
                return Err("invalid recovery grant");
            }
            authorization = Some(Zeroizing::new(format!("Bearer {token}")));
            (
                "POST",
                format!(
                    "recovery/{}",
                    if command == "recovery-commit" {
                        "commit"
                    } else {
                        "cancel"
                    }
                ),
                Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"session_id":args[2]}))
                        .map_err(|_| "request encoding failed")?,
                ),
            )
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "client runtime unavailable")?;
    let (status, body) = runtime.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            exchange(
                &config.operator_socket,
                method,
                &route,
                &payload,
                authorization.as_deref().map(|v| v.as_str()),
            ),
        )
        .await
        .map_err(|_| "recovery timeout; inspect recovery-status before retrying")?
    })?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "invalid recovery response")?;
    let returned_grant = match value
        .as_object_mut()
        .ok_or("invalid recovery response")?
        .remove("authorization")
    {
        Some(serde_json::Value::String(token)) => Some(Zeroizing::new(token)),
        Some(_) => return Err("invalid recovery authorization"),
        None => None,
    };
    if status.is_success() {
        if let Some(path) = grant_output {
            let token = returned_grant
                .as_ref()
                .ok_or("missing recovery authorization")?;
            if !valid_hex(token, 64) {
                return Err("invalid recovery authorization");
            }
            write_private(path, token.as_bytes())?;
            value["authorization_file_written"] = serde_json::json!(true);
        } else if returned_grant.is_some() {
            return Err("unexpected recovery authorization");
        }
    }
    // Print only public progress/receipts, never the one-purpose grant or shares.
    println!(
        "{}",
        serde_json::to_string(&value).map_err(|_| "invalid recovery response")?
    );
    if status.is_success() {
        Ok(true)
    } else {
        Err("recovery rejected; inspect recovery-status and the configured intent")
    }
}
fn read_share(path: &Path) -> Result<Share, &'static str> {
    let bytes = secret(path)?;
    let encoded = std::str::from_utf8(&bytes)
        .map_err(|_| "invalid share file")?
        .trim_end_matches(['\r', '\n']);
    Share::parse(encoded)
}
fn save_shares(path: &Path, shares: &[Share]) -> Result<(), &'static str> {
    save_shares_using(path, shares, write_private)
}
fn save_shares_using(
    path: &Path,
    shares: &[Share],
    mut persist: impl FnMut(&Path, &[u8]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "share output directory must be new")?;
    for (index, share) in shares.iter().enumerate() {
        let target = path.join(format!("share-{:02}.txt", index + 1));
        // Keep the entire partial set on failure; never delete ceremony evidence.
        persist(&target, share.encode().as_bytes())?;
    }
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| "share directory sync failed; preserve output for investigation")?;
    sync_parent(path)
}
fn offline(args: &[String]) -> Result<bool, &'static str> {
    let command = args[0].as_str();
    if matches!(
        command,
        "membership-promotion-prepare"
            | "membership-promotion-complete-prepare"
            | "membership-learner-removal-prepare"
            | "membership-voter-removal-prepare"
            | "membership-removal-complete-prepare"
            | "membership-replacement-prepare"
            | "membership-replacement-complete-prepare"
    ) {
        let count = match command {
            "membership-promotion-prepare"
            | "membership-voter-removal-prepare"
            | "membership-replacement-prepare" => 6,
            "membership-learner-removal-prepare" => 5,
            _ => 4,
        };
        if args.len() != count {
            return Err("usage: membership preparation COMMAND CHAIN ROOT_SHA384 NEW_CANDIDATE followed by its required node IDs; see member-removal.md and learner-promotion.md");
        }
        let chain =
            pqc_service::cluster::authority::successor::Chain::load(Path::new(&args[1]), &args[2])?;
        let effective = chain.verify(&args[2])?;
        let nodes = args[4..]
            .iter()
            .map(|value| {
                value
                    .parse::<u64>()
                    .map_err(|_| "invalid membership target node ID")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let candidate = match command {
            "membership-promotion-prepare" => effective.prepare_promotion(nodes)?,
            "membership-promotion-complete-prepare" => effective.prepare_promotion_completion()?,
            "membership-learner-removal-prepare" => effective.prepare_learner_removal(nodes[0])?,
            "membership-voter-removal-prepare" => effective.prepare_voter_removal(nodes)?,
            "membership-removal-complete-prepare" => effective.prepare_removal_completion()?,
            "membership-replacement-prepare" => {
                effective.prepare_replacement(nodes[0], nodes[1])?
            }
            _ => effective.prepare_replacement_completion()?,
        };
        write_private(Path::new(&args[3]), &candidate.encode()?)?;
        println!(
            "{}",
            serde_json::json!({"candidate_sha384":candidate.digest()?,"result":"candidate_prepared_not_submitted"})
        );
        return Ok(true);
    }
    if command == "membership-possession" {
        if args.len() != 5 {
            return Err(
                "usage: membership-possession CANDIDATE EXPECTED_SHA384 IDENTITY_CONFIG NEW_PROOF",
            );
        }
        let candidate =
            pqc_service::cluster::authority::successor::Candidate::load(Path::new(&args[1]))?;
        if candidate.digest()? != args[2] {
            return Err("membership candidate digest or encoding mismatch");
        }
        let signer = pqc_service::integrity::Identity::load_configuration(
            &std::path::absolute(&args[3]).map_err(|_| "identity path unavailable")?,
        )?;
        let proof = candidate.possession(&signer)?;
        write_private(
            Path::new(&args[4]),
            &serde_json::to_vec(&proof).map_err(|_| "membership proof encoding failed")?,
        )?;
        println!(
            "{}",
            serde_json::json!({"candidate_sha384":candidate.digest()?,"node_id":signer.node_id(),"result":"possession_prepared_not_admitted"})
        );
        return Ok(true);
    }
    if matches!(
        command,
        "membership-chain-initialize"
            | "membership-chain-verify"
            | "membership-successor-prepare"
            | "membership-successor-verify"
    ) {
        use pqc_service::cluster::authority::{
            successor::{Candidate, Chain, Proposal},
            FoundingRoot,
        };
        let valid = match command {
            "membership-chain-initialize" => args.len() == 4,
            "membership-chain-verify" => args.len() == 3,
            _ => args.len() == 5,
        };
        if !valid {
            return Err("usage: membership-chain-initialize ROOT ROOT_SHA384 NEW_CHAIN | membership-chain-verify CHAIN ROOT_SHA384 | membership-successor-prepare CHAIN ROOT_SHA384 PROPOSAL NEW_CANDIDATE | membership-successor-verify CHAIN ROOT_SHA384 CANDIDATE CANDIDATE_SHA384");
        }
        let chain = if command == "membership-chain-initialize" {
            let chain = Chain::founding(FoundingRoot::load(Path::new(&args[1]), &args[2])?)?;
            write_private(Path::new(&args[3]), &chain.encode()?)?;
            chain
        } else {
            Chain::load(Path::new(&args[1]), &args[2])?
        };
        let effective = chain.verify(&args[2])?;
        if command.starts_with("membership-successor-") {
            let candidate = if command == "membership-successor-prepare" {
                let candidate = effective.prepare(Proposal::load(Path::new(&args[3]))?)?;
                write_private(Path::new(&args[4]), &candidate.encode()?)?;
                candidate
            } else {
                let candidate = Candidate::load(Path::new(&args[3]))?;
                effective.verify_candidate(&candidate)?;
                if candidate.digest()? != args[4] {
                    return Err("membership candidate digest mismatch");
                }
                candidate
            };
            println!(
                "{}",
                serde_json::json!({"candidate_sha384":candidate.digest()?,"runtime_authorization":"none"})
            );
        } else {
            println!("{}", effective.status()?);
        }
        return Ok(true);
    }
    if matches!(command, "membership-plan" | "membership-plan-verify") {
        use pqc_service::cluster::membership_planning::{Input, Plan};
        if args.len() != 3 {
            return Err("usage: membership-plan INPUT NEW_PLAN | membership-plan-verify PLAN EXPECTED_SHA384");
        }
        let plan = if command == "membership-plan" {
            let plan = Input::load(Path::new(&args[1]))?.prepare()?;
            write_private(Path::new(&args[2]), &plan.encode()?)?;
            plan
        } else {
            let plan = Plan::load(Path::new(&args[1]))?;
            if plan.digest()? != args[2] {
                return Err("membership plan digest mismatch");
            }
            plan
        };
        println!(
            "{}",
            serde_json::json!({"plan_sha384":plan.digest()?,"runtime_authorization":"none"})
        );
        return Ok(true);
    }
    if command.starts_with("membership-root-") {
        use pqc_service::cluster::authority::{FoundingRoot, Preparation};
        let valid = match command {
            "membership-root-prepare" | "membership-root-verify" => args.len() == 3,
            "membership-root-export-trust" => args.len() == 4,
            _ => false,
        };
        if !valid {
            return Err("usage: membership-root-prepare INPUT NEW_DOCUMENT | membership-root-verify DOCUMENT EXPECTED_ROOT_SHA384 | membership-root-export-trust DOCUMENT EXPECTED_ROOT_SHA384 NEW_TRUST_FILE");
        }
        let input =
            std::path::absolute(&args[1]).map_err(|_| "membership root path unavailable")?;
        let root = match command {
            "membership-root-prepare" => {
                let root = FoundingRoot::prepare(Preparation::load(&input)?)?;
                write_private(Path::new(&args[2]), &root.encode()?)?;
                root
            }
            "membership-root-verify" => FoundingRoot::load(&input, &args[2])?,
            "membership-root-export-trust" => {
                let root = FoundingRoot::load(&input, &args[2])?;
                write_private(Path::new(&args[3]), &root.encode_trust()?)?;
                root
            }
            _ => return Err("unknown membership root command"),
        };
        println!(
            "{}",
            serde_json::to_string(&root.summary()?)
                .map_err(|_| "membership root summary unavailable")?
        );
        return Ok(true);
    }
    if command.starts_with("machine-rollover-") {
        use pqc_service::integrity::rollover::{ApprovalRole, Bundle, Endorsement, Transition};
        let absolute = |value: &str| -> Result<PathBuf, &'static str> {
            let path = Path::new(value);
            if path.is_absolute() {
                Ok(path.to_owned())
            } else {
                std::env::current_dir()
                    .map(|root| root.join(path))
                    .map_err(|_| "machine rollover path unavailable")
            }
        };
        match command {
            "machine-rollover-stage-plan" => {
                if args.len() != 5 {
                    return Err("usage: machine-rollover-stage-plan INSTALLATION WITNESSES NEW_ROOT NEW_PLAN");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let witnesses = pqc_service::integrity::inspection::witness::WitnessSet::load(
                    &absolute(&args[2])?,
                )?;
                let plan = pqc_service::integrity::inspection::staging::Plan::create(
                    &installation,
                    witnesses,
                    &absolute(&args[3])?,
                )?;
                write_private(
                    Path::new(&args[4]),
                    &serde_json::to_vec(&plan).map_err(|_| "staging plan encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"quarantine_copy_planned_not_prepared","root":plan.root,"plan_sha384":plan.fingerprint()?})
                );
            }
            "machine-rollover-stage-approve" => {
                if args.len() != 6 {
                    return Err("usage: machine-rollover-stage-approve INSTALLATION PLAN SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let plan =
                    pqc_service::integrity::inspection::staging::Plan::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid staging approval role"),
                };
                let approval = pqc_service::integrity::inspection::staging::Approval::issue(
                    &installation,
                    &plan,
                    &signer,
                    role,
                )?;
                write_private(
                    Path::new(&args[5]),
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "staging approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"quarantine_copy_approved_not_prepared","plan_sha384":approval.plan_sha384})
                );
            }
            "machine-rollover-stage-authorize" => {
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-stage-authorize INSTALLATION PLAN NEW_PERMIT APPROVAL...");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let plan =
                    pqc_service::integrity::inspection::staging::Plan::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| {
                        pqc_service::integrity::inspection::staging::Approval::load(&absolute(p)?)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = pqc_service::integrity::inspection::staging::Permit::collect(
                    &installation,
                    plan,
                    approvals,
                )?;
                write_private(
                    Path::new(&args[3]),
                    &serde_json::to_vec(&permit).map_err(|_| "staging permit encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"quarantine_copy_authorized_not_prepared","permit_sha384":permit.fingerprint()?})
                );
            }
            "machine-rollover-stage-copy" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-stage-copy INSTALLATION PERMIT");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let permit = pqc_service::integrity::inspection::staging::Permit::load(&absolute(
                    &args[2],
                )?)?;
                println!(
                    "{}",
                    serde_json::to_string(&permit.copy_quarantined(&installation)?)
                        .map_err(|_| "staging status encoding failed")?
                );
            }
            "machine-rollover-stage-check" => {
                if args.len() != 3 {
                    return Err(
                        "usage: machine-rollover-stage-check NEW_ROOT EXPECTED_PERMIT_SHA384",
                    );
                }
                println!(
                    "{}",
                    serde_json::to_string(&pqc_service::integrity::inspection::staging::check(
                        &absolute(&args[1])?,
                        &args[2]
                    )?)
                    .map_err(|_| "staging check encoding failed")?
                );
            }
            "machine-rollover-stage-inventory" => {
                if args.len() != 5 {
                    return Err("usage: machine-rollover-stage-inventory INSTALLATION NEW_ROOT EXPECTED_PERMIT_SHA384 NEW_REPORT");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let inventory = pqc_service::integrity::inspection::staging::inventory(
                    &installation,
                    &absolute(&args[2])?,
                    &args[3],
                )?;
                write_private(
                    Path::new(&args[4]),
                    &serde_json::to_vec(&inventory)
                        .map_err(|_| "captured inventory encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({
                        "result":inventory.result,
                        "phase":inventory.phase,
                        "permit_sha384":inventory.permit_sha384,
                        "source_freshness_verified":false,
                        "source_fenced":false,
                        "activated":false,
                    })
                );
            }
            "machine-rollover-transform-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation,
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-transform-plan INSTALLATION CAPTURE_ROOT CAPTURE_PERMIT_SHA384 OUTPUTS NEW_PLAN");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let outputs = transformation::Outputs::load(&absolute(&args[4])?)?;
                let plan = transformation::Plan::create(
                    &installation,
                    &absolute(&args[2])?,
                    &args[3],
                    outputs,
                )?;
                write_private(
                    Path::new(&args[5]),
                    &serde_json::to_vec(&plan)
                        .map_err(|_| "transformation plan encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"transformation_planned_not_prepared","plan_sha384":plan.fingerprint()?})
                );
            }
            "machine-rollover-transform-approve" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation,
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-transform-approve INSTALLATION PLAN SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let plan = transformation::Plan::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid transformation approval role"),
                };
                let approval =
                    transformation::Approval::issue(&installation, &plan, &signer, role)?;
                write_private(
                    Path::new(&args[5]),
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "transformation approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"transformation_approved_not_prepared","plan_sha384":approval.plan_sha384})
                );
            }
            "machine-rollover-transform-authorize" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation,
                };
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-transform-authorize INSTALLATION PLAN NEW_PERMIT APPROVAL...");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let plan = transformation::Plan::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| transformation::Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = transformation::Permit::collect(&installation, plan, approvals)?;
                write_private(
                    Path::new(&args[3]),
                    &serde_json::to_vec(&permit)
                        .map_err(|_| "transformation permit encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"transformation_authorized_not_activated","permit_sha384":permit.fingerprint()?})
                );
            }
            "machine-rollover-transform-local"
            | "machine-rollover-transform-receiver"
            | "machine-rollover-transform-service" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-transform-local|machine-rollover-transform-receiver|machine-rollover-transform-service INSTALLATION PERMIT SUCCESSOR_SIGNER_CONFIG");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let permit = transformation::Permit::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let component = transformation::Component {
                    kind: if command == "machine-rollover-transform-local" {
                        transformation::Kind::LocalAudit
                    } else if command == "machine-rollover-transform-service" {
                        transformation::Kind::Service
                    } else {
                        transformation::Kind::Receiver
                    },
                    scope: signer.scope().into(),
                    node_id: signer.node_id(),
                };
                let status = match component.kind {
                    transformation::Kind::LocalAudit => {
                        permit.transform_local(&installation, &component, &signer)?
                    }
                    transformation::Kind::Receiver => {
                        permit.transform_receiver(&installation, &component, &signer)?
                    }
                    transformation::Kind::Service => {
                        permit.transform_service(&installation, &component, &signer)?
                    }
                };
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "transformation status encoding failed")?
                );
            }
            "machine-rollover-transform-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-transform-check INSTALLATION NEW_ROOT TRANSFORMATION_PERMIT_SHA384");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status = transformation::check(&installation, &absolute(&args[2])?, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "transformation check encoding failed")?
                );
            }
            "machine-rollover-prepare-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::{preparation::Draft, Permit},
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-prepare-plan INSTALLATION TRANSFORMATION_PERMIT NEW_DRAFT");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::create(&installation, Permit::load(&absolute(&args[2])?)?)?;
                write_private(
                    &absolute(&args[3])?,
                    &serde_json::to_vec(&draft).map_err(|_| "preparation draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"artifact_graph_preparation_planned_not_retired","draft_sha384":draft.fingerprint()?})
                );
            }
            "machine-rollover-prepare-approve" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::{Approval, Draft},
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-prepare-approve INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid preparation approval role"),
                };
                let approval = Approval::issue(&installation, &draft, &signer, role)?;
                write_private(
                    &absolute(&args[5])?,
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "preparation approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"artifact_graph_preparation_approved_not_retired","draft_sha384":approval.draft_sha384})
                );
            }
            "machine-rollover-prepare-finish" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::{Approval, Draft, Prepared},
                };
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-prepare-finish INSTALLATION DRAFT PREPARED_FILE APPROVAL...");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let status =
                    Prepared::finish(&installation, draft, approvals, &absolute(&args[3])?)?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "preparation status encoding failed")?
                );
            }
            "machine-rollover-prepare-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation::preparation::Prepared,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-prepare-check INSTALLATION PREPARED_FILE PREPARED_SHA384");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status =
                    Prepared::load(&absolute(&args[2])?)?.check(&installation, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "preparation check encoding failed")?
                );
            }
            "machine-rollover-successor-activation-local-complete"
            | "machine-rollover-successor-activation-local-active-status" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::activation::Commit, Component, Kind,
                };
                if args.len() != 10 {
                    return Err("usage: machine-rollover-successor-activation-local-complete|machine-rollover-successor-activation-local-active-status COMMIT COMMIT_SHA384 PREPARATION_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID MAIN_CONFIGURATION");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[4])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[5])?)?;
                let kind = match args[6].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid activation component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[7].clone(),
                    node_id: args[8].parse().map_err(|_| "invalid activation node ID")?,
                };
                let configuration = absolute(&args[9])?;
                if args[0] == "machine-rollover-successor-activation-local-active-status" {
                    let status = commit.inspect_local_activation(
                        &args[2],
                        &args[3],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string(&status)
                            .map_err(|_| "activation status encoding failed")?
                    );
                } else {
                    let result = commit.complete_local_delivery(
                        &args[2],
                        &args[3],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string(&result)
                            .map_err(|_| "activation completion encoding failed")?
                    );
                }
            }
            "machine-rollover-successor-activation-completion-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::activation::delivery::{
                        completion::Complete, Intent,
                    },
                    Component, Kind,
                };
                if args.len() != 11 {
                    return Err("usage: machine-rollover-successor-activation-completion-public-check COMPLETE COMPLETE_SHA384 PREPARATION PREPARATION_SHA384 COMMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let complete = Complete::load(&absolute(&args[1])?)?;
                let intent = Intent::load(&absolute(&args[3])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[6])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[7])?)?;
                let kind = match args[8].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid completion component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[9].clone(),
                    node_id: args[10].parse().map_err(|_| "invalid completion node ID")?,
                };
                let result = complete.check_public(
                    &args[2],
                    &intent,
                    &args[4],
                    &args[5],
                    &trust,
                    &component,
                    recipient.id(),
                )?;
                println!("{}", result);
            }
            "machine-rollover-successor-activation-local-prepare"
            | "machine-rollover-successor-activation-local-status" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::activation::Commit, Component, Kind,
                };
                if args.len() != 9 {
                    return Err("usage: machine-rollover-successor-activation-local-prepare|machine-rollover-successor-activation-local-status COMMIT COMMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID MAIN_CONFIGURATION");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid local delivery component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7]
                        .parse()
                        .map_err(|_| "invalid local delivery node ID")?,
                };
                let configuration = absolute(&args[8])?;
                let result = if args[0] == "machine-rollover-successor-activation-local-status" {
                    commit.inspect_local_delivery(
                        &args[2],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?
                } else {
                    commit.prepare_local_delivery(
                        &args[2],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?
                };
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local delivery report encoding failed")?
                );
            }
            "machine-rollover-successor-activation-local-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::activation::delivery::Intent, Component,
                    Kind,
                };
                if args.len() != 9 {
                    return Err("usage: machine-rollover-successor-activation-local-public-check PREPARATION PREPARATION_SHA384 COMMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let intent = Intent::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[4])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[5])?)?;
                let kind = match args[6].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid local delivery component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[7].clone(),
                    node_id: args[8]
                        .parse()
                        .map_err(|_| "invalid local delivery node ID")?,
                };
                let result =
                    intent.check_public(&args[2], &args[3], &trust, &component, recipient.id())?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local delivery verification encoding failed")?
                );
            }
            "machine-rollover-successor-activation-plan" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::{
                        activation::{Draft, ReadinessFiles},
                        authorization::Permit,
                    },
                    Component, Kind,
                };
                if args.len() != 11 {
                    return Err("usage: machine-rollover-successor-activation-plan PERMIT PERMIT_SHA384 READINESS_INPUT VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID SECONDS NEW_DRAFT");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let readiness = ReadinessFiles::load(&absolute(&args[3])?)?.read()?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[4])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[5])?)?;
                let kind = match args[6].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid activation component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[7].clone(),
                    node_id: args[8].parse().map_err(|_| "invalid activation node ID")?,
                };
                let seconds = args[9]
                    .parse()
                    .map_err(|_| "invalid activation collection duration")?;
                let draft = Draft::create(
                    permit,
                    &args[2],
                    &trust,
                    &component,
                    recipient.id(),
                    readiness,
                    seconds,
                )?;
                let output = draft.publish(&absolute(&args[10])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"complete_readiness_activation_proposed_not_installed",
                    "draft_sha384":draft.fingerprint()?, "draft_file":output, "readiness_receipts":draft.readiness.len(),
                    "activated":false})
                );
            }
            "machine-rollover-successor-activation-approve" => {
                use pqc_service::integrity::inspection::transformation::preparation::successor_configuration::activation::{Approval,Draft};
                if args.len() != 5 {
                    return Err("usage: machine-rollover-successor-activation-approve DRAFT DRAFT_SHA384 SIGNER_CONFIG NEW_APPROVAL");
                }
                let draft = Draft::load(&absolute(&args[1])?)?;
                if draft.fingerprint()? != args[2] {
                    return Err("activation draft differs from independently recorded fingerprint");
                }
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let approval = Approval::issue(&draft, &signer)?;
                approval.publish(&draft, &absolute(&args[4])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"complete_successor_activation_approved_not_installed",
                    "draft_sha384":approval.draft_sha384,"scope":approval.scope,"node_id":approval.node_id,"activated":false})
                );
            }
            "machine-rollover-successor-activation-finish" => {
                use pqc_service::integrity::inspection::transformation::preparation::successor_configuration::activation::{Approval,Commit,Draft};
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-successor-activation-finish DRAFT DRAFT_SHA384 COMMIT_FILE APPROVAL...");
                }
                let draft = Draft::load(&absolute(&args[1])?)?;
                if draft.fingerprint()? != args[2] {
                    return Err("activation draft differs from independently recorded fingerprint");
                }
                let approvals = args[4..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let commit = Commit::finish(draft, &args[2], approvals, &absolute(&args[3])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"complete_successor_activation_authorized_not_installed",
                    "commit_sha384":commit.fingerprint()?,"readiness_receipts":commit.draft.readiness.len(),
                    "successor_approvals":commit.approvals.len(),"activation_authorized":true,"activated":false})
                );
            }
            "machine-rollover-successor-activation-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::activation::Commit, Component, Kind,
                };
                if args.len() != 8 {
                    return Err("usage: machine-rollover-successor-activation-public-check COMMIT COMMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid activation component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7].parse().map_err(|_| "invalid activation node ID")?,
                };
                let result = commit.check_public(&args[2], &trust, &component, recipient.id())?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "activation verification encoding failed")?
                );
            }
            "machine-rollover-successor-ready-prepare"
            | "machine-rollover-successor-ready-status" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::authorization::Permit, Component, Kind,
                };
                if args.len() != 9 {
                    return Err("usage: machine-rollover-successor-ready-prepare|machine-rollover-successor-ready-status PERMIT PERMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID MAIN_CONFIGURATION");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid successor readiness component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7]
                        .parse()
                        .map_err(|_| "invalid successor readiness node ID")?,
                };
                let configuration = absolute(&args[8])?;
                if args[0] == "machine-rollover-successor-ready-status" {
                    let status = permit.local_successor_status(
                        &args[2],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string(&status)
                            .map_err(|_| "successor readiness status encoding failed")?
                    );
                } else {
                    let ready = permit.prepare_local_successor(
                        &args[2],
                        &trust,
                        &component,
                        recipient.id(),
                        &configuration,
                    )?;
                    println!(
                        "{}",
                        serde_json::json!({
                            "result":"local_successor_ready_not_activated", "ready_sha384":ready.fingerprint()?,
                            "component":ready.selection.content.component, "receipt_file":ready.receipt_path(),
                            "ready":true, "private_credentials_verified":true, "current_custody_verified":true,
                            "activated":false
                        })
                    );
                }
            }
            "machine-rollover-successor-ready-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::{
                        authorization::Permit, readiness::Ready,
                    },
                    Component, Kind,
                };
                if args.len() != 10 {
                    return Err("usage: machine-rollover-successor-ready-public-check PERMIT PERMIT_SHA384 READY_FILE READY_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let ready = Ready::load(&absolute(&args[3])?)?;
                if ready.fingerprint()? != args[4] {
                    return Err(
                        "successor readiness differs from independently recorded fingerprint",
                    );
                }
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[5])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[6])?)?;
                let kind = match args[7].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid successor readiness component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[8].clone(),
                    node_id: args[9]
                        .parse()
                        .map_err(|_| "invalid successor readiness node ID")?,
                };
                let result =
                    ready.check_public(&permit, &args[2], &trust, &component, recipient.id())?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "successor readiness verification encoding failed")?
                );
            }
            "machine-rollover-successor-credentials-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::authorization::Permit, Component, Kind,
                };
                if args.len() != 10 {
                    return Err("usage: machine-rollover-successor-credentials-check PERMIT PERMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID MAIN_CONFIGURATION NEW_OBSERVATION");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid credential component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7].parse().map_err(|_| "invalid credential node ID")?,
                };
                let output = permit.draft.artifact_path(&absolute(&args[9])?)?;
                let result = permit.check_local_credentials(
                    &args[2],
                    &trust,
                    &component,
                    recipient.id(),
                    &absolute(&args[8])?,
                )?;
                write_private(
                    &output,
                    &serde_json::to_vec(&result.observation)
                        .map_err(|_| "credential observation encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":result.result,"observation_sha384":result.observation.fingerprint()?,
                    "nonce":result.observation.content.nonce,"roles_checked":result.observation.content.roles,
                    "private_credentials_verified":result.private_credentials_verified,
                    "data_root_custody_established":result.data_root_custody_established,
                    "network_connectivity_verified":result.network_connectivity_verified,"ready":result.ready,"activated":result.activated})
                );
            }
            "machine-rollover-successor-credentials-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::{
                        authorization::Permit, credentials::Observation,
                    },
                    Component, Kind,
                };
                if args.len() != 10 {
                    return Err("usage: machine-rollover-successor-credentials-public-check PERMIT PERMIT_SHA384 OBSERVATION NONCE VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let observation = Observation::load(&absolute(&args[3])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[5])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[6])?)?;
                let kind = match args[7].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid credential observation component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[8].clone(),
                    node_id: args[9]
                        .parse()
                        .map_err(|_| "invalid credential observation node ID")?,
                };
                let result = observation.check_public(
                    &permit,
                    &args[2],
                    &trust,
                    &component,
                    recipient.id(),
                    &args[4],
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "credential observation verification encoding failed")?
                );
            }
            "machine-rollover-successor-config-generate" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::{
                        successor_configuration::generation::Request, Prepared,
                    },
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-successor-config-generate ORIGINAL_INSTALLATION PREPARED_FILE PREPARED_SHA384 CREDENTIAL_REFERENCES NEW_SETTINGS_DIRECTORY");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let prepared = Prepared::load(&absolute(&args[2])?)?;
                let request = Request::load(&absolute(&args[4])?)?;
                let result = prepared.generate_successor_configuration(
                    &original,
                    &args[3],
                    &request,
                    &absolute(&args[5])?,
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "generated settings report encoding failed")?
                );
            }
            "machine-rollover-successor-config-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::{
                        quiescence::retirement::Certificate,
                        successor_configuration::authorization::Draft,
                    },
                };
                if args.len() != 7 {
                    return Err("usage: machine-rollover-successor-config-plan ORIGINAL_INSTALLATION RETIREMENT_CERTIFICATE RETIREMENT_SHA384 PROPOSED_INSTALLATION SECONDS NEW_DRAFT");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let retirement = Certificate::load(&absolute(&args[2])?)?;
                let proposed = Installation::load(&absolute(&args[4])?)?;
                let seconds = args[5]
                    .parse()
                    .map_err(|_| "invalid configuration approval duration")?;
                let draft = Draft::create(&original, retirement, &args[3], proposed, seconds)?;
                write_private(
                    &draft.artifact_path(&absolute(&args[6])?)?,
                    &serde_json::to_vec(&draft)
                        .map_err(|_| "configuration draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"successor_configuration_proposed_not_ready",
                    "draft_sha384":draft.fingerprint()?,"ready":false,"activated":false})
                );
            }
            "machine-rollover-successor-config-approve" => {
                use pqc_service::integrity::inspection::transformation::preparation::successor_configuration::authorization::{Approval,Draft};
                if args.len() != 5 {
                    return Err("usage: machine-rollover-successor-config-approve DRAFT DRAFT_SHA384 SIGNER_CONFIG NEW_APPROVAL");
                }
                let draft = Draft::load(&absolute(&args[1])?)?;
                if draft.fingerprint()? != args[2] {
                    return Err("configuration draft differs from recorded fingerprint");
                }
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let approval = Approval::issue(&draft, &signer)?;
                write_private(
                    &draft.artifact_path(&absolute(&args[4])?)?,
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "configuration approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"successor_configuration_approved_not_ready",
                    "draft_sha384":approval.draft_sha384,"scope":approval.scope,"node_id":approval.node_id})
                );
            }
            "machine-rollover-successor-config-authorize" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::successor_configuration::authorization::{
                        Approval, Draft, Permit,
                    },
                };
                if args.len() < 6 || args.len() > 133 {
                    return Err("usage: machine-rollover-successor-config-authorize ORIGINAL_INSTALLATION DRAFT DRAFT_SHA384 NEW_PERMIT APPROVAL...");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                if draft.fingerprint()? != args[3] {
                    return Err("configuration draft differs from recorded fingerprint");
                }
                let approvals = args[5..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = Permit::collect(&original, draft, approvals)?;
                write_private(
                    &permit.draft.artifact_path(&absolute(&args[4])?)?,
                    &serde_json::to_vec(&permit)
                        .map_err(|_| "configuration authorization encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"successor_configuration_authorized_not_ready",
                    "permit_sha384":permit.fingerprint()?,"approvals":permit.approvals.len(),"ready":false,"activated":false})
                );
            }
            "machine-rollover-successor-config-current-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::successor_configuration::authorization::Permit,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-successor-config-current-check ORIGINAL_INSTALLATION PERMIT PERMIT_SHA384");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let report = permit.inspect_current(&original, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|_| "configuration inspection encoding failed")?
                );
            }
            "machine-rollover-successor-config-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::successor_configuration::authorization::Permit, Component, Kind,
                };
                if args.len() != 8 {
                    return Err("usage: machine-rollover-successor-config-public-check PERMIT PERMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let permit = Permit::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid configuration public component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7]
                        .parse()
                        .map_err(|_| "invalid configuration public node ID")?,
                };
                let report = permit.check_public(&args[2], &trust, &component, recipient.id())?;
                println!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|_| "configuration public verification encoding failed")?
                );
            }
            "machine-rollover-successor-config-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation::preparation::Prepared,
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-successor-config-check ORIGINAL_INSTALLATION PREPARED_FILE PREPARED_SHA384 PROPOSED_INSTALLATION");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let prepared = Prepared::load(&absolute(&args[2])?)?;
                let proposed = Installation::load(&absolute(&args[4])?)?;
                let report =
                    prepared.inspect_successor_configuration(&original, &proposed, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|_| "successor configuration report encoding failed")?
                );
            }
            "machine-rollover-abort-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::{abort::Draft, Permit},
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-abort-plan ORIGINAL_INSTALLATION CURRENT_INSTALLATION QUIESCENCE_PERMIT SECONDS NEW_DRAFT");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let current = Installation::load(&absolute(&args[2])?)?;
                let base = Permit::load(&absolute(&args[3])?)?;
                let seconds = args[4].parse().map_err(|_| "invalid abort duration")?;
                let draft = Draft::create(&original, current, base, seconds)?;
                write_private(
                    &absolute(&args[5])?,
                    &serde_json::to_vec(&draft).map_err(|_| "abort draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_abort_planned_not_restored","draft_sha384":draft.fingerprint()?,"sources":draft.evidence.sources.len(),"data_changed_since_capture":draft.evidence.data_changed_since_capture})
                );
            }
            "machine-rollover-abort-renew-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::{Draft, Permit},
                };
                if args.len() != 7 {
                    return Err("usage: machine-rollover-abort-renew-plan ORIGINAL_INSTALLATION CURRENT_INSTALLATION PREVIOUS_PERMIT PREVIOUS_SHA384 SECONDS NEW_DRAFT");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let current = Installation::load(&absolute(&args[2])?)?;
                let previous = Permit::load(&absolute(&args[3])?)?;
                let seconds = args[5]
                    .parse()
                    .map_err(|_| "invalid abort renewal duration")?;
                let draft = Draft::renew(&original, current, previous, &args[4], seconds)?;
                write_private(
                    &absolute(&args[6])?,
                    &serde_json::to_vec(&draft)
                        .map_err(|_| "abort renewal draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_abort_renewal_planned_not_restored","draft_sha384":draft.fingerprint()?,"previous_permit_sha384":args[4],"source_admission_restored":false,"successor_activated":false})
                );
            }
            "machine-rollover-abort-approve" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::{Approval, Draft},
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-abort-approve ORIGINAL_INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid abort approval role"),
                };
                let approval = Approval::issue(&original, &draft, &signer, role)?;
                write_private(
                    &absolute(&args[5])?,
                    &serde_json::to_vec(&approval).map_err(|_| "abort approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_abort_approved_not_restored","draft_sha384":approval.draft_sha384})
                );
            }
            "machine-rollover-abort-authorize" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::{Approval, Draft, Permit},
                };
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-abort-authorize ORIGINAL_INSTALLATION DRAFT NEW_PERMIT APPROVAL...");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = Permit::collect(&original, draft, approvals)?;
                write_private(
                    &absolute(&args[3])?,
                    &serde_json::to_vec(&permit).map_err(|_| "abort permit encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_abort_authorized_not_restored","permit_sha384":permit.fingerprint()?,"source_admission_restored":false,"successor_activated":false})
                );
            }
            "machine-rollover-abort-prepare" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::{preparation::quiescence::abort::Permit, Component, Kind},
                };
                if args.len() != 7 {
                    return Err("usage: machine-rollover-abort-prepare ORIGINAL_INSTALLATION PERMIT SIGNER_CONFIG service|local-audit|receiver SCOPE NODE_ID");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let kind = match args[4].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid abort preparation component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[5].clone(),
                    node_id: args[6]
                        .parse()
                        .map_err(|_| "invalid abort source node ID")?,
                };
                let ready = permit.prepare(&original, &component, &signer)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_abort_ready_not_restored","ready":ready,"source_admission_restored":false,"successor_activated":false})
                );
            }
            "machine-rollover-abort-status" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::Permit,
                };
                if args.len() != 3 {
                    return Err(
                        "usage: machine-rollover-abort-status ORIGINAL_INSTALLATION PERMIT",
                    );
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let result = Permit::load(&absolute(&args[2])?)?.preparation_status(&original)?;
                println!(
                    "{}",
                    serde_json::to_string(&result).map_err(|_| "abort status encoding failed")?
                );
            }
            "machine-rollover-abort-commit" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::{preparation::Commit, Permit},
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-abort-commit ORIGINAL_INSTALLATION PERMIT NEW_COMMIT");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let commit = Commit::finish(&original, permit, &absolute(&args[3])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"abort_committed_not_restored","commit_sha384":commit.fingerprint()?,"source_admission_restored":false,"successor_activated":false})
                );
            }
            "machine-rollover-abort-local-prepare" => {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::{
                    Commit, decision::local_return,
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-abort-local-prepare COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let artifact = local_return::load_artifact(&absolute(&args[3])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[4])?)?;
                let result = commit.prepare_local_return(&args[2], &artifact, &signer)?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local return preparation encoding failed")?
                );
            }
            "machine-rollover-abort-local-archive-plan" => {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::{
                    Commit, decision::local_return,
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-abort-local-archive-plan COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let artifact = local_return::load_artifact(&absolute(&args[3])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[4])?)?;
                let result = commit.prepare_local_archive_plan(&args[2], &artifact, &signer)?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local return preparation encoding failed")?
                );
            }
            "machine-rollover-abort-local-archive" => {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::{
                    Commit, decision::local_return,
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-abort-local-archive COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let artifact = local_return::load_artifact(&absolute(&args[3])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[4])?)?;
                let result = commit.archive_local_return_metadata(&args[2], &artifact, &signer)?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local return preparation encoding failed")?
                );
            }
            "machine-rollover-abort-local-complete" => {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::{
                    Commit, decision::local_return,
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-abort-local-complete COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let artifact = local_return::load_artifact(&absolute(&args[3])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[4])?)?;
                let result = commit.complete_local_return(&args[2], &artifact, &signer)?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "local return preparation encoding failed")?
                );
            }
            "machine-rollover-abort-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::quiescence::abort::preparation::Commit, Component, Kind,
                };
                if args.len() != 8 {
                    return Err("usage: machine-rollover-abort-public-check COMMIT COMMIT_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID");
                }
                let commit = Commit::load(&absolute(&args[1])?)?;
                let pinned =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let kind = match args[5].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid public abort component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[6].clone(),
                    node_id: args[7]
                        .parse()
                        .map_err(|_| "invalid public abort node ID")?,
                };
                let result = commit.check_public(&args[2], &pinned, &component, recipient.id())?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "public abort check encoding failed")?
                );
            }
            "machine-rollover-abort-commit-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::preparation::Commit,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-abort-commit-check ORIGINAL_INSTALLATION COMMIT COMMIT_SHA384");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let result =
                    Commit::load(&absolute(&args[2])?)?.check_prepared(&original, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "abort commit check encoding failed")?
                );
            }
            "machine-rollover-abort-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::abort::Permit,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-abort-check ORIGINAL_INSTALLATION PERMIT PERMIT_SHA384");
                }
                let original = Installation::load(&absolute(&args[1])?)?;
                let result = Permit::load(&absolute(&args[2])?)?.check(&original, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&result).map_err(|_| "abort check encoding failed")?
                );
            }
            "machine-rollover-retire-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::{retirement::Draft, Certificate},
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-retire-plan INSTALLATION QUIESCENCE_CERTIFICATE SECONDS NEW_DRAFT");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let certificate = Certificate::load(&absolute(&args[2])?)?;
                let seconds = args[3].parse().map_err(|_| "invalid retirement duration")?;
                let draft = Draft::create(&installation, certificate, seconds)?;
                write_private(
                    &absolute(&args[4])?,
                    &serde_json::to_vec(&draft).map_err(|_| "retirement draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_retirement_planned_not_selected","draft_sha384":draft.fingerprint()?,"sources":draft.quiescence.receipts.len(),"expires_at":draft.expires_at})
                );
            }
            "machine-rollover-retire-approve" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::retirement::{Approval, Draft},
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-retire-approve INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid retirement approval role"),
                };
                let approval = Approval::issue(&installation, &draft, &signer, role)?;
                write_private(
                    &absolute(&args[5])?,
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "retirement approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_retirement_approved_not_selected","draft_sha384":draft.fingerprint()?})
                );
            }
            "machine-rollover-retire-authorize" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::retirement::{
                        Approval, Draft, Permit,
                    },
                };
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-retire-authorize INSTALLATION DRAFT NEW_PERMIT APPROVAL...");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = Permit::collect(&installation, draft, approvals)?;
                write_private(
                    &absolute(&args[3])?,
                    &serde_json::to_vec(&permit)
                        .map_err(|_| "retirement permit encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_retirement_authorized_not_selected","permit_sha384":permit.fingerprint()?,"sources":permit.draft.quiescence.receipts.len()})
                );
            }
            "machine-rollover-retire-apply" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::{
                        preparation::quiescence::retirement::Permit, Component, Kind,
                    },
                };
                if args.len() != 7 {
                    return Err("usage: machine-rollover-retire-apply INSTALLATION PERMIT service|local-audit|receiver SCOPE NODE_ID SIGNER_CONFIG");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let kind = match args[3].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid retirement source kind"),
                };
                let component = Component {
                    kind,
                    scope: args[4].clone(),
                    node_id: args[5].parse().map_err(|_| "invalid retirement node ID")?,
                };
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[6])?)?;
                let receipt = permit.apply(&installation, &component, &signer)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_retired_not_activated","component":component,"receipt_sha384":receipt.fingerprint()?,"successor_activated":false})
                );
            }
            "machine-rollover-retire-status" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::retirement::Permit,
                };
                if args.len() != 3 {
                    return Err("usage: machine-rollover-retire-status INSTALLATION PERMIT");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status = Permit::load(&absolute(&args[2])?)?.status(&installation)?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "retirement status encoding failed")?
                );
            }
            "machine-rollover-retire-finish" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::retirement::{Certificate, Permit},
                };
                if args.len() != 4 {
                    return Err(
                        "usage: machine-rollover-retire-finish INSTALLATION PERMIT NEW_CERTIFICATE",
                    );
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let certificate = Certificate::finish(&installation, permit, &absolute(&args[3])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"complete_source_retirement_not_activated","certificate_sha384":certificate.fingerprint()?,"selection_sha384":certificate.selection.fingerprint()?,"sources":certificate.receipts.len(),"successor_activated":false})
                );
            }
            "machine-rollover-retire-public-check" => {
                use pqc_service::integrity::inspection::transformation::{
                    preparation::quiescence::retirement::{public::PinnedRole, Certificate},
                    Component, Kind,
                };
                if args.len() != 9 {
                    return Err("usage: machine-rollover-retire-public-check CERTIFICATE CERTIFICATE_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC original|successor service|local-audit|receiver SCOPE NODE_ID");
                }
                let certificate = Certificate::load(&absolute(&args[1])?)?;
                let trust =
                    pqc_service::integrity::Trust::load_configuration(&absolute(&args[3])?)?;
                let recipient = pqc_service::audit::Recipient::load(&absolute(&args[4])?)?;
                let role = match args[5].as_str() {
                    "original" => PinnedRole::Original,
                    "successor" => PinnedRole::Successor,
                    _ => return Err("invalid retirement public pin role"),
                };
                let kind = match args[6].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid retirement public component kind"),
                };
                let component = Component {
                    kind,
                    scope: args[7].clone(),
                    node_id: args[8]
                        .parse()
                        .map_err(|_| "invalid retirement public node ID")?,
                };
                let result =
                    certificate.check_public(&args[2], &trust, &component, recipient.id(), role)?;
                println!(
                    "{}",
                    serde_json::to_string(&result)
                        .map_err(|_| "retirement public result encoding failed")?
                );
            }
            "machine-rollover-retire-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::retirement::Certificate,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-retire-check INSTALLATION CERTIFICATE CERTIFICATE_SHA384");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status =
                    Certificate::load(&absolute(&args[2])?)?.check(&installation, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "retirement certificate status encoding failed")?
                );
            }
            "machine-rollover-quiesce-plan" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::{quiescence::Draft, Prepared},
                };
                if args.len() != 5 {
                    return Err("usage: machine-rollover-quiesce-plan INSTALLATION PREPARED_FILE SECONDS NEW_DRAFT");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let prepared = Prepared::load(&absolute(&args[2])?)?;
                let seconds = args[3]
                    .parse::<u64>()
                    .map_err(|_| "invalid quiescence duration")?;
                let draft = Draft::create(&installation, prepared, seconds)?;
                write_private(
                    &absolute(&args[4])?,
                    &serde_json::to_vec(&draft).map_err(|_| "quiescence draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_quiescence_planned_not_applied","draft_sha384":draft.fingerprint()?,"sources":draft.sources.len(),"expires_at":draft.expires_at})
                );
            }
            "machine-rollover-quiesce-approve" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::{Approval, Draft},
                };
                if args.len() != 6 {
                    return Err("usage: machine-rollover-quiesce-approve INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid quiescence approval role"),
                };
                let approval = Approval::issue(&installation, &draft, &signer, role)?;
                write_private(
                    &absolute(&args[5])?,
                    &serde_json::to_vec(&approval)
                        .map_err(|_| "quiescence approval encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_quiescence_approved_not_applied","draft_sha384":approval.draft_sha384})
                );
            }
            "machine-rollover-quiesce-authorize" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::{Approval, Draft, Permit},
                };
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-quiesce-authorize INSTALLATION DRAFT NEW_PERMIT APPROVAL...");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let draft = Draft::load(&absolute(&args[2])?)?;
                let approvals = args[4..]
                    .iter()
                    .map(|p| Approval::load(&absolute(p)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let permit = Permit::collect(&installation, draft, approvals)?;
                write_private(
                    &absolute(&args[3])?,
                    &serde_json::to_vec(&permit)
                        .map_err(|_| "quiescence permit encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_quiescence_authorized_not_applied","permit_sha384":permit.fingerprint()?,"sources":permit.draft.sources.len()})
                );
            }
            "machine-rollover-quiesce-apply" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::{preparation::quiescence::Permit, Component, Kind},
                };
                if args.len() != 7 {
                    return Err("usage: machine-rollover-quiesce-apply INSTALLATION PERMIT service|local-audit|receiver SCOPE NODE_ID SIGNER_CONFIG");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let kind = match args[3].as_str() {
                    "service" => Kind::Service,
                    "local-audit" => Kind::LocalAudit,
                    "receiver" => Kind::Receiver,
                    _ => return Err("invalid quiescence source kind"),
                };
                let component = Component {
                    kind,
                    scope: args[4].clone(),
                    node_id: args[5].parse().map_err(|_| "invalid quiescence node ID")?,
                };
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[6])?)?;
                let receipt = permit.apply(&installation, &component, &signer)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"source_quiesced_not_retired","permit_sha384":receipt.permit_sha384,"component":receipt.component,"receipt_sha384":pqc_service::identity::fingerprint(&serde_json::to_vec(&receipt).map_err(|_| "quiescence receipt encoding failed")?)})
                );
            }
            "machine-rollover-quiesce-status" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation, transformation::preparation::quiescence::Permit,
                };
                if args.len() != 3 {
                    return Err("usage: machine-rollover-quiesce-status INSTALLATION PERMIT");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status = Permit::load(&absolute(&args[2])?)?.status(&installation)?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "quiescence status encoding failed")?
                );
            }
            "machine-rollover-quiesce-finish" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::{Certificate, Permit},
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-quiesce-finish INSTALLATION PERMIT CERTIFICATE_FILE");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let permit = Permit::load(&absolute(&args[2])?)?;
                let certificate = Certificate::finish(&installation, permit, &absolute(&args[3])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"complete_source_quiescence_not_retired","certificate_sha384":certificate.fingerprint()?,"sources":certificate.receipts.len(),"retired":false,"activated":false})
                );
            }
            "machine-rollover-quiesce-check" => {
                use pqc_service::integrity::inspection::{
                    installation::Installation,
                    transformation::preparation::quiescence::Certificate,
                };
                if args.len() != 4 {
                    return Err("usage: machine-rollover-quiesce-check INSTALLATION CERTIFICATE CERTIFICATE_SHA384");
                }
                let installation = Installation::load(&absolute(&args[1])?)?;
                let status =
                    Certificate::load(&absolute(&args[2])?)?.check(&installation, &args[3])?;
                println!(
                    "{}",
                    serde_json::to_string(&status)
                        .map_err(|_| "quiescence certificate status encoding failed")?
                );
            }
            "machine-rollover-intent" => {
                if args.len() != 4 {
                    return Err(
                        "usage: machine-rollover-intent INSTALLATION SECONDS NEW_INTENT_FILE",
                    );
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let lifetime = args[2]
                    .parse::<u64>()
                    .map_err(|_| "invalid inspection witness lifetime")?;
                let intent = pqc_service::integrity::inspection::witness::Intent::create(
                    &installation,
                    lifetime,
                )?;
                write_private(
                    Path::new(&args[3]),
                    &serde_json::to_vec(&intent)
                        .map_err(|_| "inspection intent encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"inspection_intent_not_prepared","intent_sha384":intent.fingerprint()?,"expires_at":intent.expires_at})
                );
            }
            "machine-rollover-witness" => {
                if args.len() != 6 {
                    return Err("usage: machine-rollover-witness INSTALLATION INTENT SIGNER_CONFIG previous-approval|successor-possession NEW_RECEIPT_FILE");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let intent = pqc_service::integrity::inspection::witness::Intent::load(&absolute(
                    &args[2],
                )?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[3])?)?;
                let role = match args[4].as_str() {
                    "previous-approval" => ApprovalRole::PreviousApproval,
                    "successor-possession" => ApprovalRole::SuccessorPossession,
                    _ => return Err("invalid inspection witness role"),
                };
                let receipt = pqc_service::integrity::inspection::witness::Receipt::issue(
                    &installation,
                    &intent,
                    &signer,
                    role,
                )?;
                write_private(
                    Path::new(&args[5]),
                    &serde_json::to_vec(&receipt)
                        .map_err(|_| "inspection receipt encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"inspection_witness_not_fenced","phase":receipt.phase,"intent_sha384":receipt.intent_sha384})
                );
            }
            "machine-rollover-witnesses" => {
                if args.len() < 5 || args.len() > 132 {
                    return Err("usage: machine-rollover-witnesses INSTALLATION INTENT NEW_SET_FILE RECEIPT_FILE...");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let intent = pqc_service::integrity::inspection::witness::Intent::load(&absolute(
                    &args[2],
                )?)?;
                let receipts = args[4..]
                    .iter()
                    .map(|p| {
                        pqc_service::integrity::inspection::witness::Receipt::load(&absolute(p)?)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let set = pqc_service::integrity::inspection::witness::WitnessSet::collect(
                    &installation,
                    intent,
                    receipts,
                )?;
                write_private(
                    Path::new(&args[3]),
                    &serde_json::to_vec(&set)
                        .map_err(|_| "inspection witness set encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"verified_inspection_witnesses_not_prepared","intent_sha384":set.intent.fingerprint()?,"receipts":set.receipts.len()})
                );
            }
            "machine-rollover-witnesses-check" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-witnesses-check INSTALLATION WITNESS_SET");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let set = pqc_service::integrity::inspection::witness::WitnessSet::load(
                    &absolute(&args[2])?,
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&set.verify(&installation)?)
                        .map_err(|_| "inspection witness verification encoding failed")?
                );
            }
            "machine-rollover-inventory" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-inventory INSTALLATION_DECLARATION NEW_REPORT_FILE");
                }
                let installation =
                    pqc_service::integrity::inspection::installation::Installation::load(
                        &absolute(&args[1])?,
                    )?;
                let report = installation.inspect()?;
                write_private(
                    Path::new(&args[2]),
                    &serde_json::to_vec(&report)
                        .map_err(|_| "installation report encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":report.result,"coverage":report.coverage,"artifacts":report.inspection.artifacts,"installation_sha384":report.installation_sha384})
                );
            }
            "machine-rollover-scan" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-scan INSPECTION_PLAN NEW_REPORT_FILE");
                }
                let plan = pqc_service::integrity::inspection::Plan::load(&absolute(&args[1])?)?;
                let report = plan.inspect()?;
                write_private(
                    Path::new(&args[2]),
                    &serde_json::to_vec(&report)
                        .map_err(|_| "machine inspection report encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":report.result,"coverage":report.coverage,"artifacts":report.artifacts,"boundaries":report.boundaries.len(),"plan_sha384":report.plan_sha384})
                );
            }
            "machine-rollover-init" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-init GENESIS_TRUST NEW_BUNDLE_FILE");
                }
                let bundle =
                    Bundle::new(pqc_service::integrity::read_trust(&absolute(&args[1])?)?)?;
                let anchor = bundle.anchor_digest()?;
                write_private(Path::new(&args[2]), &bundle.encode(&anchor)?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"prepared_not_activated","original_anchor_sha384":anchor,"epoch":0})
                );
            }
            "machine-rollover-plan" => {
                if args.len() != 5 {
                    return Err("usage: machine-rollover-plan CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 NEXT_TRUST NEW_DRAFT_FILE");
                }
                let bundle = Bundle::load(&absolute(&args[1])?, &args[2])?;
                let next = pqc_service::integrity::read_trust(&absolute(&args[3])?)?;
                let transition = bundle.prepare(&args[2], next)?;
                write_private(
                    Path::new(&args[4]),
                    &serde_json::to_vec(&transition)
                        .map_err(|_| "machine draft encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"prepared_not_activated","epoch":transition.epoch})
                );
            }
            "machine-rollover-endorse" => {
                if args.len() != 7 {
                    return Err("usage: machine-rollover-endorse CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 DRAFT_FILE SIGNER_CONFIG previous|successor NEW_ENDORSEMENT_FILE");
                }
                let role = match args[5].as_str() {
                    "previous" => ApprovalRole::PreviousApproval,
                    "successor" => ApprovalRole::SuccessorPossession,
                    _ => {
                        return Err("machine rollover approval role must be previous or successor")
                    }
                };
                let bundle = Bundle::load(&absolute(&args[1])?, &args[2])?;
                let transition = Transition::load(&absolute(&args[3])?)?;
                let signer =
                    pqc_service::integrity::Identity::load_configuration(&absolute(&args[4])?)?;
                let proof = bundle.endorse(&args[2], &transition, &signer, role)?;
                let endorsement = Endorsement {
                    version: 1,
                    role,
                    proof,
                };
                write_private(
                    Path::new(&args[6]),
                    &serde_json::to_vec(&endorsement)
                        .map_err(|_| "machine endorsement encoding failed")?,
                )?;
                println!(
                    "{}",
                    serde_json::json!({"result":"prepared_not_activated","node_id":signer.node_id(),"key_id":signer.key_id(),"role":role,"epoch":transition.epoch})
                );
            }
            "machine-rollover-finish" => {
                if !(6..=133).contains(&args.len()) {
                    return Err("usage: machine-rollover-finish CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 DRAFT_FILE NEW_BUNDLE_FILE ENDORSEMENT_FILE...");
                }
                let bundle = Bundle::load(&absolute(&args[1])?, &args[2])?;
                let transition = Transition::load(&absolute(&args[3])?)?;
                let endorsements = args[5..]
                    .iter()
                    .map(|path| Endorsement::load(&absolute(path)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let bundle = bundle.collect(&args[2], transition, endorsements)?;
                let tip = bundle.verify(&args[2])?;
                write_private(Path::new(&args[4]), &bundle.encode(&args[2])?)?;
                println!(
                    "{}",
                    serde_json::json!({"result":"prepared_not_activated","original_anchor_sha384":args[2],"current_trust_sha384":tip.trust_digest(),"epoch":bundle.transitions.len()})
                );
            }
            "machine-rollover-inspect" => {
                if args.len() != 3 {
                    return Err("usage: machine-rollover-inspect BUNDLE ORIGINAL_ANCHOR_SHA384");
                }
                let bundle = Bundle::load(&absolute(&args[1])?, &args[2])?;
                let tip = bundle.verify(&args[2])?;
                println!(
                    "{}",
                    serde_json::json!({"result":"verified_not_activated","original_anchor_sha384":args[2],"current_trust_sha384":tip.trust_digest(),"epoch":bundle.transitions.len(),"active_nodes":tip.node_ids()})
                );
            }
            _ => return Err("unknown machine rollover preparation command"),
        }
        return Ok(true);
    }
    if command == "initialize-local-audit" {
        if args.len() != 3 {
            return Err("usage: initialize-local-audit SERVER_CONFIG NEW_DIRECTORY");
        }
        #[derive(Deserialize)]
        struct Server {
            integrity: pqc_service::integrity::Config,
            #[serde(default)]
            storage_cipher: pqc_service::envelope::StorageCipher,
            #[serde(default)]
            audit_delivery_file: Option<PathBuf>,
        }
        let configuration: Server = serde_json::from_slice(
            &std::fs::read(&args[1]).map_err(|_| "server configuration unavailable")?,
        )
        .map_err(|_| "invalid server configuration")?;
        let source = std::sync::Arc::new(pqc_service::integrity::Identity::load(
            &configuration.integrity,
        )?);
        let publisher = configuration
            .audit_delivery_file
            .as_ref()
            .map(|path| pqc_service::audit_publisher::Prepared::load(path, source.clone()))
            .transpose()?;
        let directory = Path::new(&args[2]);
        let descriptor = pqc_service::local_audit::Prepared::provision(
            directory,
            source,
            configuration.storage_cipher,
            publisher.as_ref(),
        )?;
        let file = directory.join("local-audit.json");
        write_private(
            &file,
            &serde_json::to_vec(&descriptor)
                .map_err(|_| "local audit configuration encoding failed")?,
        )?;
        std::fs::File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| "local audit configuration sync failed")?;
        println!(
            "{}",
            serde_json::json!({"version":1,"config_file":file,"database_id":descriptor.database_id})
        );
        return Ok(true);
    }
    if command == "generate-audit-recipient" {
        if args.len() != 2 {
            return Err("usage: generate-audit-recipient NEW_DIRECTORY");
        }
        let directory = Path::new(&args[1]);
        let generated = pqc_service::audit::Recipient::generate()?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(|_| "audit recipient directory must be new")?;
        let private = directory.join("audit-recipient-private.json");
        let public = directory.join("audit-recipient-public.json");
        if write_private(&private, generated.secret_document())
            .and_then(|_| write_private(&public, &generated.recipient.public_document()?))
            .is_err()
        {
            return Err(
                "audit recipient provisioning failed; preserve output directory for investigation",
            );
        }
        sync_parent(directory)?;
        let directory = directory
            .canonicalize()
            .map_err(|_| "audit recipient directory unavailable")?;
        println!(
            "{}",
            serde_json::json!({"version":1,"recipient_id":generated.recipient.id(),
            "public_key_file":directory.join("audit-recipient-public.json"),"private_key_file":directory.join("audit-recipient-private.json")})
        );
        return Ok(true);
    }
    if command == "audit-decrypt" {
        if args.len() != 5 {
            return Err("usage: audit-decrypt VERIFICATION_CONFIG RECIPIENT_PRIVATE_FILE ENVELOPE_FILE NEW_EVENT_FILE");
        }
        let absolute = |value: &str| -> Result<PathBuf, &'static str> {
            let path = Path::new(value);
            if path.is_absolute() {
                Ok(path.to_owned())
            } else {
                std::env::current_dir()
                    .map(|directory| directory.join(path))
                    .map_err(|_| "audit path unavailable")
            }
        };
        let trust = pqc_service::integrity::Trust::load_configuration(&absolute(&args[1])?)?;
        let input = absolute(&args[3])?;
        let metadata =
            std::fs::symlink_metadata(&input).map_err(|_| "audit envelope unavailable")?;
        if !metadata.is_file() || metadata.len() > pqc_service::audit::MAX_ENVELOPE_BYTES as u64 {
            return Err("audit envelope must be a bounded regular file");
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&input)
            .map_err(|_| "audit envelope unavailable")?;
        let mut encoded = Vec::new();
        file.take(pqc_service::audit::MAX_ENVELOPE_BYTES as u64 + 1)
            .read_to_end(&mut encoded)
            .map_err(|_| "audit envelope unavailable")?;
        let event = pqc_service::audit::Envelope::parse(&encoded)?;
        event.verify(&trust)?;
        let keys = pqc_service::audit::RecipientKeys::load(&absolute(&args[2])?)?;
        let plaintext = event.open(&trust, &keys)?;
        write_private(Path::new(&args[4]), &plaintext)?;
        println!(
            "{}",
            serde_json::json!({"result":"verified_audit_event_written"})
        );
        return Ok(true);
    }
    if command == "generate-machine-identity" {
        if args.len() != 4 {
            return Err("usage: generate-machine-identity NEW_DIRECTORY SCOPE NODE_ID");
        }
        let node_id = args[3]
            .parse::<u64>()
            .map_err(|_| "invalid machine node id")?;
        let material = pqc_service::integrity::generate(&args[2], node_id)?;
        let directory = Path::new(&args[1]);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(|_| "machine identity output directory must be new")?;
        let private = directory.join("machine-private.json");
        let public = directory.join("machine-trust.json");
        let trust = pqc_service::integrity::TrustedKeys {
            version: 1,
            scope: args[2].clone(),
            keys: vec![material.public.clone()],
        };
        let encoded = serde_json::to_vec(&trust).map_err(|_| "machine trust encoding failed")?;
        if write_private(&private, material.secret_document())
            .and_then(|_| write_private(&public, &encoded))
            .is_err()
        {
            return Err(
                "machine identity provisioning failed; preserve output directory for investigation",
            );
        }
        sync_parent(directory)?;
        let directory = directory
            .canonicalize()
            .map_err(|_| "machine identity directory unavailable")?;
        println!(
            "{}",
            serde_json::json!({"version":1,"scope":args[2],"node_id":node_id,"key_id":material.public.key_id,"secret_key_file":directory.join("machine-private.json"),"trusted_keys_file":directory.join("machine-trust.json")})
        );
        return Ok(true);
    }
    if command == "merge-machine-trust" {
        if !(3..=66).contains(&args.len()) {
            return Err("usage: merge-machine-trust NEW_PUBLIC_FILE PUBLIC_TRUST_FILE...");
        }
        let mut documents = Vec::new();
        for source in &args[2..] {
            let path = Path::new(source);
            let path = if path.is_absolute() {
                path.to_owned()
            } else {
                std::env::current_dir()
                    .map_err(|_| "machine trust input unavailable")?
                    .join(path)
            };
            documents.push(pqc_service::integrity::read_trust(&path)?);
        }
        let trust = pqc_service::integrity::combine_trust(documents)?;
        let encoded = serde_json::to_vec(&trust).map_err(|_| "machine trust encoding failed")?;
        write_private(Path::new(&args[1]), &encoded)?;
        println!(
            "{}",
            serde_json::json!({"version":1,"scope":trust.scope,"keys":trust.keys.len(),"trusted_keys_file":Path::new(&args[1]).canonicalize().map_err(|_|"machine trust output unavailable")?})
        );
        return Ok(true);
    }
    if command == "generate-shares" || command == "split-key" {
        let offset = usize::from(command == "split-key");
        if args.len() != 4 + offset {
            return Err("usage: generate-shares NEW_DIRECTORY THRESHOLD SHARES | split-key UNSEAL_KEY_FILE NEW_DIRECTORY THRESHOLD SHARES");
        }
        let key = if offset == 1 {
            let bytes = secret(Path::new(&args[1]))?;
            if bytes.len() != 32 {
                return Err("unseal key must contain exactly 32 raw bytes");
            }
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&bytes);
            key
        } else {
            Zeroizing::new(crypto::random::<32>()?)
        };
        let threshold = args[2 + offset]
            .parse::<u8>()
            .map_err(|_| "invalid threshold")?;
        let count = args[3 + offset]
            .parse::<u8>()
            .map_err(|_| "invalid share count")?;
        let shares = shamir::split(&key, threshold, count)?;
        drop(key);
        save_shares(Path::new(&args[1 + offset]), &shares)?;
        println!(
            "{}",
            serde_json::json!({"result":"shares_written","manual_unseal":{"mode":"shamir","threshold":threshold,"shares":count,"session_timeout_seconds":600},"files_written":shares.len()})
        );
        return Ok(true);
    }
    if command == "recover-key" {
        if args.len() < 6 || args.len() > 4 + shamir::MAX_SHARES as usize {
            return Err(
                "usage: recover-key DATABASE VERIFICATION_CONFIG NEW_KEY_FILE SHARE_FILE...",
            );
        }
        let trust_path = Path::new(&args[2]);
        let trust_path = if trust_path.is_absolute() {
            trust_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|_| "verification configuration unavailable")?
                .join(trust_path)
        };
        let trust = pqc_service::integrity::Trust::load_configuration(&trust_path)?;
        let shares: Vec<_> = args[4..]
            .iter()
            .map(|p| read_share(Path::new(p)))
            .collect::<Result<_, _>>()?;
        let key = shamir::combine(&shares)?;
        Store::verify_recovery_key(Path::new(&args[1]), &key, &trust)?;
        write_private(Path::new(&args[3]), &*key)?;
        println!(
            "{}",
            serde_json::json!({"result":"verified_recovery_key_written"})
        );
        return Ok(true);
    }
    Ok(false)
}
#[derive(Serialize)]
struct ShareBody<'a> {
    share: &'a str,
    initialize: bool,
}
#[derive(Deserialize, Serialize)]
enum SealMode {
    #[serde(rename = "shamir")]
    Shamir,
}
#[derive(Deserialize, Serialize)]
enum Version {
    #[serde(rename = "v1")]
    V1,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Sealed,
    Unsealed,
    Sealing,
    Unsealing,
    Shutdown,
    Faulted,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    Forbidden,
    Unauthorized,
    InvalidLifecycleState,
    UnsealRejected,
    InvalidRequest,
    PayloadTooLarge,
    RequestTimeout,
    Unavailable,
    RateLimited,
    Overloaded,
    NotFound,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    api_version: Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    membership: Option<pqc_service::cluster::authority::MembershipStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<pqc_service::cluster::authority::approvals::PendingProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    online_changes_available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    online_actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intent_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<MaintenanceOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<pqc_service::key_lifecycle::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    targets: Option<Vec<pqc_service::key_lifecycle::TargetObservation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancellation: Option<pqc_service::key_lifecycle::CancellationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance_result: Option<pqc_service::key_lifecycle::MaintenanceCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<AuditSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outbox: Option<pqc_service::audit_outbox::Statistics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster: Option<pqc_service::cluster::Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authentication_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_recovery_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_approvers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hierarchy_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    storage_key_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_key_operation: Option<pqc_service::key_lifecycle::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance: Option<pqc_service::key_lifecycle::Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    storage_cipher: Option<pqc_service::envelope::StorageCipher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<Phase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initialized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_mode: Option<SealMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_threshold: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_shares: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_progress: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_session_expires_in_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unseal_initializing: Option<bool>,
}
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum MaintenanceOutcome {
    Committed,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipSubmissionReply {
    api_version: Version,
    operation_id: String,
    intent_sha384: String,
    state: String,
    commit_confirmed: bool,
    membership_submission: Option<pqc_service::cluster::MembershipAccepted>,
    absence_proves_rollback: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipOutcomeReply {
    api_version: Version,
    operation_id: String,
    intent_sha384: String,
    snapshot: String,
    state: String,
    membership_receipt: Option<pqc_service::cluster::authority::application::Receipt>,
    absence_proves_rollback: bool,
}
fn validate_online_actions(available: bool, actions: &[String]) -> Result<(), &'static str> {
    if available == actions.is_empty()
        || (!actions.is_empty()
            && actions.iter().map(String::as_str).collect::<Vec<_>>()
                != pqc_service::cluster::membership_planning::ONLINE_ACTIONS)
    {
        return Err("invalid membership online capabilities");
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OutcomeRequest {
    intent: pqc_service::key_lifecycle::Intent,
    intent_sha384: String,
}
fn outcome_payload(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let bytes = secret(path)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid maintenance intent file")?;
    let selected = value.get("maintenance").unwrap_or(&value);
    let intent = serde_json::from_value(
        selected
            .get("intent")
            .cloned()
            .ok_or("missing maintenance intent")?,
    )
    .map_err(|_| "invalid maintenance intent")?;
    let intent_sha384 = selected
        .get("intent_sha384")
        .and_then(|v| v.as_str())
        .ok_or("missing maintenance intent digest")?
        .to_string();
    let request = OutcomeRequest {
        intent,
        intent_sha384,
    };
    if request.intent.digest()? != request.intent_sha384 {
        return Err("maintenance intent digest mismatch");
    }
    serde_json::to_vec(&request)
        .map(Zeroizing::new)
        .map_err(|_| "maintenance lookup unavailable")
}
fn validate_target_observations(
    targets: &[pqc_service::key_lifecycle::TargetObservation],
    digest: &str,
) -> Result<(), &'static str> {
    if targets.len() > 5
        || targets.iter().any(|v| v.target_node == 0)
        || targets
            .windows(2)
            .any(|v| v[0].target_node >= v[1].target_node)
    {
        return Err("invalid maintenance target set");
    }
    for target in targets {
        if let Some(observation) = &target.observation {
            observation.validate_structure()?;
            if observation.intent_sha384 != digest || observation.target_node != target.target_node
            {
                return Err("maintenance target observation mismatch");
            }
        }
    }
    Ok(())
}
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AuditSnapshot {
    LocalCommitted,
}
fn run() -> Result<(), &'static str> {
    platform::restrict_umask();
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let insecure = args.iter().any(|a| a == "--insecure-development");
    args.retain(|a| a != "--insecure-development");
    if args.len() < 2 {
        return Err("usage: pqc-control membership-learner-removal-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE NODE_ID | membership-voter-removal-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE NODE_ID NODE_ID | membership-removal-complete-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE | membership-replacement-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE OLD_NODE_ID LEARNER_NODE_ID | membership-replacement-complete-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE | membership-chain-initialize ROOT ROOT_SHA384 NEW_CHAIN | membership-chain-verify CHAIN ROOT_SHA384 | membership-successor-prepare CHAIN ROOT_SHA384 PROPOSAL NEW_CANDIDATE | membership-successor-verify CHAIN ROOT_SHA384 CANDIDATE CANDIDATE_SHA384 | membership-plan INPUT NEW_PLAN | membership-plan-verify PLAN EXPECTED_SHA384 | membership-root-prepare INPUT NEW_DOCUMENT | membership-root-verify DOCUMENT EXPECTED_ROOT_SHA384 | machine-rollover-stage-plan|machine-rollover-stage-approve|machine-rollover-stage-authorize|machine-rollover-stage-copy|machine-rollover-stage-check|machine-rollover-stage-inventory|machine-rollover-transform-plan|machine-rollover-transform-approve|machine-rollover-transform-authorize|machine-rollover-transform-local|machine-rollover-transform-receiver|machine-rollover-transform-service|machine-rollover-transform-check|machine-rollover-prepare-plan|machine-rollover-prepare-approve|machine-rollover-prepare-finish|machine-rollover-prepare-check|machine-rollover-successor-config-check|machine-rollover-successor-activation-local-complete|machine-rollover-successor-activation-local-active-status|machine-rollover-successor-activation-completion-public-check|machine-rollover-successor-activation-local-prepare|machine-rollover-successor-activation-local-status|machine-rollover-successor-activation-local-public-check|machine-rollover-successor-activation-plan|machine-rollover-successor-activation-approve|machine-rollover-successor-activation-finish|machine-rollover-successor-activation-public-check|machine-rollover-successor-ready-prepare|machine-rollover-successor-ready-status|machine-rollover-successor-ready-public-check|machine-rollover-successor-credentials-check|machine-rollover-successor-credentials-public-check|machine-rollover-successor-config-generate|machine-rollover-successor-config-plan|machine-rollover-successor-config-approve|machine-rollover-successor-config-authorize|machine-rollover-successor-config-current-check|machine-rollover-successor-config-public-check|machine-rollover-abort-plan|machine-rollover-abort-renew-plan|machine-rollover-abort-approve|machine-rollover-abort-authorize|machine-rollover-abort-prepare|machine-rollover-abort-status|machine-rollover-abort-commit|machine-rollover-abort-local-prepare|machine-rollover-abort-local-archive-plan|machine-rollover-abort-local-archive|machine-rollover-abort-local-complete|machine-rollover-abort-public-check|machine-rollover-abort-commit-check|machine-rollover-abort-check|machine-rollover-retire-plan|machine-rollover-retire-approve|machine-rollover-retire-authorize|machine-rollover-retire-apply|machine-rollover-retire-status|machine-rollover-retire-finish|machine-rollover-retire-check|machine-rollover-retire-public-check|machine-rollover-quiesce-plan|machine-rollover-quiesce-approve|machine-rollover-quiesce-authorize|machine-rollover-quiesce-apply|machine-rollover-quiesce-status|machine-rollover-quiesce-finish|machine-rollover-quiesce-check|machine-rollover-intent|machine-rollover-witness|machine-rollover-witnesses|machine-rollover-witnesses-check|machine-rollover-inventory|machine-rollover-scan|machine-rollover-init|machine-rollover-plan|machine-rollover-endorse|machine-rollover-finish|machine-rollover-inspect (see machine-rollover-design.md and source-abort-design.md) | initialize-local-audit SERVER_CONFIG NEW_DIRECTORY | generate-audit-recipient NEW_DIRECTORY | audit-decrypt VERIFICATION_CONFIG RECIPIENT_PRIVATE_FILE ENVELOPE_FILE NEW_EVENT_FILE | generate-machine-identity NEW_DIRECTORY SCOPE NODE_ID | merge-machine-trust NEW_PUBLIC_FILE PUBLIC_TRUST_FILE... | membership-possession CANDIDATE EXPECTED_SHA384 IDENTITY_CONFIG NEW_PROOF | membership-readiness CONFIG NODE_ID | membership-start CONFIG CANDIDATE | membership-approve|membership-cancel|membership-outcome CONFIG OPERATION_ID INTENT_SHA384 | membership-commit CONFIG OPERATION_ID INTENT_SHA384 [POSSESSION_FILE] | status|membership|membership-pending|audit-status|seal|reset-unseal|rekey-start|rotate-storage-start CONFIG | recovery-plan|recovery-status CONFIG | recovery-start CONFIG INTENT_SHA384 NEW_GRANT_FILE | recovery-share CONFIG SESSION_ID INTENT_SHA384 SHARE_FILE | recovery-commit|recovery-cancel CONFIG SESSION_ID GRANT_FILE | maintenance-share CONFIG SESSION_ID INTENT_SHA384 current|replacement SHARE_FILE | maintenance-commit|maintenance-cancel CONFIG SESSION_ID INTENT_SHA384 | backup-start|backup-status OPERATOR_CONFIG | backup-share OPERATOR_CONFIG SESSION_ID INTENT_SHA384 SHARE_FILE | backup-export OPERATOR_CONFIG SESSION_ID INTENT_SHA384 NEW_BACKUP_FILE | backup-cancel OPERATOR_CONFIG SESSION_ID INTENT_SHA384 | backup-inspect BACKUP_FILE | backup-restore SERVER_CONFIG BACKUP_FILE NEW_DIRECTORY --old-cluster-fenced SHARE_FILE... | cluster-seal|cluster-seal-status CONFIG | cluster-unseal CONFIG SHARE_FILE [--initialize] | unseal CONFIG SHARE_FILE [--initialize] | generate-shares NEW_DIRECTORY THRESHOLD SHARES | split-key KEY_FILE NEW_DIRECTORY THRESHOLD SHARES | recover-key DATABASE VERIFICATION_CONFIG NEW_KEY_FILE SHARE_FILE... [--insecure-development]");
    }
    if insecure {
        eprintln!("WARNING: operator client development-only memory protection bypass");
    } else {
        platform::harden().map_err(|_| "operator client memory protection unavailable")?;
    }
    if offline(&args)? {
        return Ok(());
    }
    if learner::command(&args, insecure)? {
        return Ok(());
    }
    if backup::command(&args)? {
        return Ok(());
    }
    if recovery_command(&args)? {
        return Ok(());
    }
    let initialize = args.iter().any(|a| a == "--initialize");
    args.retain(|a| a != "--initialize");
    let command = args[0].as_str();
    let valid = match command {
        "status"
        | "membership"
        | "membership-pending"
        | "audit-status"
        | "seal"
        | "cluster-seal"
        | "cluster-seal-status"
        | "reset-unseal"
        | "rekey-start"
        | "identity-reload" => args.len() == 2 && !initialize,
        "rotate-storage-start" => (2..=7).contains(&args.len()) && !initialize,
        "unseal" | "cluster-unseal" => args.len() == 3,
        "maintenance-outcome" => args.len() == 3 && !initialize,
        "identity-disable" | "identity-enable" => args.len() == 3 && !initialize,
        "revoke-token" => args.len() == 4 && !initialize,
        "maintenance-commit" | "maintenance-cancel" => args.len() == 4 && !initialize,
        "membership-start" => args.len() == 3 && !initialize,
        "membership-readiness" => args.len() == 3 && !initialize,
        "membership-approve" | "membership-cancel" | "membership-outcome" => {
            args.len() == 4 && !initialize
        }
        "membership-commit" => (4..=5).contains(&args.len()) && !initialize,
        "maintenance-share" => {
            args.len() == 6 && !initialize && ["current", "replacement"].contains(&args[4].as_str())
        }
        _ => false,
    };
    if !valid {
        return Err("invalid control arguments");
    }
    if command.starts_with("maintenance-")
        && command != "maintenance-outcome"
        && !(args[2].len() == 32 && args[2].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid maintenance session id");
    }
    if command.starts_with("maintenance-")
        && command != "maintenance-outcome"
        && !(args[3].len() == 96
            && args[3]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err("invalid maintenance intent digest");
    }
    let config: Config =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| "configuration unavailable")?)
            .map_err(|_| "invalid operator configuration")?;
    let token = secret(
        config
            .operator_token_file
            .as_deref()
            .ok_or("operator token file required")?,
    )?;
    if !(32..=16384).contains(&token.len()) || !token.iter().all(|b| b.is_ascii_graphic()) {
        return Err("invalid operator token");
    }
    let authorization = Zeroizing::new(format!(
        "Bearer {}",
        std::str::from_utf8(&token).map_err(|_| "invalid operator token")?
    ));
    drop(token);
    let (route, payload) = match command {
        "membership" => ("cluster/membership", Zeroizing::new(Vec::new())),
        "membership-pending" => ("cluster/membership/pending", Zeroizing::new(Vec::new())),
        "membership-readiness" => {
            let node = args[2]
                .parse::<u64>()
                .map_err(|_| "invalid learner node ID")?;
            if node == 0 {
                return Err("invalid learner node ID");
            }
            (
                "cluster/membership/learner-readiness",
                Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"node_id":node}))
                        .map_err(|_| "readiness request encoding failed")?,
                ),
            )
        }
        "membership-start" => {
            let candidate =
                pqc_service::cluster::authority::successor::Candidate::load(Path::new(&args[2]))?;
            (
                "cluster/membership/start",
                Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"candidate":candidate}))
                        .map_err(|_| "membership request encoding failed")?,
                ),
            )
        }
        "membership-approve" | "membership-cancel" | "membership-commit" | "membership-outcome" => {
            for digest in [&args[2], &args[3]] {
                if digest.len() != 96
                    || !digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("invalid membership operation or intent digest");
                }
            }
            let mut payload = serde_json::json!({"operation_id":args[2],"intent_sha384":args[3]});
            if command == "membership-commit" && args.len() == 5 {
                let proof = pqc_service::integrity::Proof::load(Path::new(&args[4]))?;
                payload["possession"] =
                    serde_json::to_value(proof).map_err(|_| "membership proof encoding failed")?;
            }
            (
                match command {
                    "membership-approve" => "cluster/membership/approve",
                    "membership-cancel" => "cluster/membership/cancel",
                    "membership-commit" => "cluster/membership/commit",
                    _ => "cluster/membership/outcome",
                },
                Zeroizing::new(
                    serde_json::to_vec(&payload)
                        .map_err(|_| "membership request encoding failed")?,
                ),
            )
        }
        "maintenance-outcome" => (
            "key-maintenance/outcome",
            outcome_payload(Path::new(&args[2]))?,
        ),
        "unseal" | "cluster-unseal" => {
            let share = read_share(Path::new(&args[2]))?;
            let encoded = share.encode();
            (
                if command == "cluster-unseal" {
                    "cluster/unseal"
                } else {
                    "unseal"
                },
                Zeroizing::new(
                    serde_json::to_vec(&ShareBody {
                        share: &encoded,
                        initialize,
                    })
                    .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "rekey-start" => (
            "key-maintenance/start",
            Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({"operation":"rekey"}))
                    .map_err(|_| "request encoding failed")?,
            ),
        ),
        "rotate-storage-start" => {
            let distribution = if args.len() == 2 {
                pqc_service::key_lifecycle::Distribution::ManualOnly
            } else {
                serde_json::from_value(serde_json::Value::String(args[2].clone()))
                    .map_err(|_| "invalid distribution mode")?
            };
            let targets = args
                .iter()
                .skip(3)
                .map(|v| v.parse::<u64>().map_err(|_| "invalid target node ID"))
                .collect::<Result<Vec<_>, _>>()?;
            let valid = if distribution == pqc_service::key_lifecycle::Distribution::Availability {
                !targets.is_empty()
                    && targets.len() <= 4
                    && targets[0] > 0
                    && targets.windows(2).all(|v| v[0] < v[1])
            } else {
                targets.is_empty()
            };
            if !valid {
                return Err(
                    "targets must be explicit unique ascending node IDs only for availability mode",
                );
            }
            ("key-maintenance/start",Zeroizing::new(serde_json::to_vec(&serde_json::json!({
                "operation":"rotate-storage","distribution":distribution,"target_nodes":targets
            })).map_err(|_|"request encoding failed")?))
        }
        "maintenance-share" => {
            #[derive(Serialize)]
            struct Body<'a> {
                session_id: &'a str,
                intent_sha384: &'a str,
                kind: &'a str,
                share: &'a str,
            }
            let share = read_share(Path::new(&args[5]))?;
            let encoded = share.encode();
            (
                "key-maintenance/share",
                Zeroizing::new(
                    serde_json::to_vec(&Body {
                        session_id: &args[2],
                        intent_sha384: &args[3],
                        kind: &args[4],
                        share: &encoded,
                    })
                    .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "maintenance-commit" | "maintenance-cancel" => {
            let route = if command == "maintenance-commit" {
                "key-maintenance/commit"
            } else {
                "key-maintenance/cancel"
            };
            (
                route,
                Zeroizing::new(
                    serde_json::to_vec(
                        &serde_json::json!({"session_id":args[2],"intent_sha384":args[3]}),
                    )
                    .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "identity-disable" | "identity-enable" => {
            let route = if command == "identity-disable" {
                "identities/disable"
            } else {
                "identities/enable"
            };
            (
                route,
                Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"id":args[2]}))
                        .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "identity-reload" => ("identities/reload", Zeroizing::new(Vec::new())),
        "revoke-token" => {
            let expiry = args[3]
                .parse::<u64>()
                .map_err(|_| "invalid credential expiry")?;
            (
                "identities/revoke-token",
                Zeroizing::new(
                    serde_json::to_vec(
                        &serde_json::json!({"credential_id":args[2],"expires_at":expiry}),
                    )
                    .map_err(|_| "request encoding failed")?,
                ),
            )
        }
        "reset-unseal" => ("unseal/reset", Zeroizing::new(Vec::new())),
        "cluster-seal" => ("cluster/seal", Zeroizing::new(Vec::new())),
        "cluster-seal-status" => ("cluster/seal-status", Zeroizing::new(Vec::new())),
        "audit-status" => ("audit", Zeroizing::new(Vec::new())),
        other => (other, Zeroizing::new(Vec::new())),
    };
    let expected_membership_candidate = if command == "membership-start" {
        #[derive(Deserialize)]
        struct Start {
            candidate: pqc_service::cluster::authority::successor::Candidate,
        }
        Some(
            serde_json::from_slice::<Start>(&payload)
                .map_err(|_| "invalid membership request")?
                .candidate
                .digest()?,
        )
    } else {
        None
    };
    let expected_lookup = if command == "maintenance-outcome" {
        Some(
            serde_json::from_slice::<OutcomeRequest>(&payload)
                .map_err(|_| "invalid maintenance lookup")?,
        )
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "client runtime unavailable")?;
    runtime.block_on(async {
        let (status, body) = tokio::time::timeout(
            std::time::Duration::from_secs(35),
            exchange(
                &config.operator_socket,
                if matches!(command, "status" | "membership" | "membership-pending" | "audit-status" | "cluster-seal-status") {
                    "GET"
                } else {
                    "POST"
                },
                route,
                &payload,
                Some(authorization.as_str()),
            ),
        )
        .await
        .map_err(|_| "control timeout; check status before retrying")??;
        drop(payload);
        drop(authorization);
        if matches!(command,"cluster-seal"|"cluster-seal-status") && status.is_success() {
            let value:serde_json::Value=serde_json::from_slice(&body).map_err(|_|"invalid cluster seal response")?;
            if value["api_version"]!="v1" || (command=="cluster-seal" && (value["state"]!="committed" || value["all_members_confirmed"]!=false)) {
                return Err("invalid cluster seal response");
            }
            println!("{}",value);
            return Ok(());
        }
        if command=="membership-readiness" && status.is_success() {
            let value:serde_json::Value=serde_json::from_slice(&body).map_err(|_|"invalid readiness reply")?;
            if value["api_version"]!="v1" || value["state"]!="learner_ready" || value["promotion_authorized"]!=false
                || value["target_node"].as_u64()!=args[2].parse::<u64>().ok() {
                return Err("readiness reply binding differs");
            }
            println!("{}", value);
            return Ok(());
        }
        if command=="membership-commit" && status.is_success() {
            let reply: MembershipSubmissionReply = serde_json::from_slice(&body).map_err(|_| "invalid membership submission response")?;
            if status != hyper::StatusCode::ACCEPTED || reply.operation_id!=args[2] || reply.intent_sha384!=args[3] || reply.commit_confirmed || reply.absence_proves_rollback
                || match (&reply.membership_submission,reply.state.as_str()) {
                    (Some(accepted),"proposal_accepted") => accepted.term==0 || accepted.index==0,
                    (None,"outcome_unknown") => false,
                    _ => true,
                }
            { return Err("invalid membership submission binding"); }
            println!("{}",serde_json::to_value(&reply).map_err(|_| "membership response encoding failed")?);
            if reply.membership_submission.is_none() {return Err("membership outcome uncertain; look up the original operation ID");}
            return Ok(());
        }
        if command=="membership-outcome" && status.is_success() {
            let reply: MembershipOutcomeReply = serde_json::from_slice(&body).map_err(|_| "invalid membership outcome response")?;
            if reply.operation_id!=args[2] || reply.intent_sha384!=args[3] || reply.snapshot!="majority_synchronized_local" || reply.absence_proves_rollback
                || match (&reply.membership_receipt,reply.state.as_str()) {
                    (Some(receipt),"committed") => receipt.encode().is_err() || receipt.operation_id()!=args[2] || receipt.intent_sha384()!=args[3],
                    (None,"not_observed") => false,
                    _ => true,
                }
            { return Err("invalid membership outcome binding"); }
            println!("{}",serde_json::to_value(reply).map_err(|_| "membership response encoding failed")?);
            return Ok(());
        }
        let value: Reply =
            serde_json::from_slice(&body).map_err(|_| "invalid operator response")?;
        if matches!(command,"membership-start"|"membership-approve"|"membership-cancel"|"membership-pending") && status.is_success() {
            validate_online_actions(value.online_changes_available.ok_or("missing membership capability")?,value.online_actions.as_deref().ok_or("missing membership online actions")?)?;
            if let Some(pending)=&value.pending {
                pending.validate()?;
                if pending.commit_available && value.online_changes_available != Some(true) {
                    return Err("membership commit eligibility contradicts capabilities");
                }
                if command=="membership-approve" && (pending.operation_id!=args[2] || pending.intent_sha384!=args[3]) {
                    return Err("membership approval response binding mismatch");
                }
                if command=="membership-start" && Some(pending.intent.context().target_authority_sha384.as_str()) != expected_membership_candidate.as_deref() {
                    return Err("membership candidate response binding mismatch");
                }
                if command=="membership-cancel" {return Err("membership cancellation did not clear local session");}
            } else if matches!(command,"membership-start"|"membership-approve") {
                return Err("missing membership pending response");
            }
            println!("{}",serde_json::json!({"api_version":"v1","pending":value.pending,"online_changes_available":value.online_changes_available,"online_actions":value.online_actions}));
            return Ok(());
        }
        if command == "audit-status" && status.is_success() {
            if !matches!(value.snapshot, Some(AuditSnapshot::LocalCommitted)) {
                return Err("invalid audit snapshot response");
            }
            value
                .outbox
                .as_ref()
                .ok_or("missing audit queue response")?
                .limits
                .validate()?;
        }
        if command == "membership" && status.is_success() {
            if value.membership.as_ref().is_some_and(|m| {
                m.snapshot != "majority_synchronized_local"
                    || !matches!(m.mode.as_str(), "fixed-rooted" | "fixed-unrooted" | "managed-rooted")
                    || m.local_node == 0
                    || validate_online_actions(m.online_changes_available, &m.online_actions).is_err()
                    || !m.configuration.is_object()
            }) {
                return Err("invalid membership status response");
            }
            println!(
                "{}",
                serde_json::json!({"api_version":"v1","membership":value.membership})
            );
            return Ok(());
        }
        if status.is_success() {
            if let Some(expected) = &expected_lookup {
                if value.session_id.as_deref() != Some(expected.intent.session_id.as_str())
                    || value.intent_sha384.as_deref() != Some(expected.intent_sha384.as_str())
                {
                    return Err("maintenance outcome binding mismatch");
                }
                match (value.outcome, value.receipt.as_ref()) {
                    (Some(MaintenanceOutcome::Committed), Some(receipt)) => {
                        receipt.validate()?;
                        if receipt.intent_sha384 != expected.intent_sha384
                            || receipt.session_id != expected.intent.session_id
                        {
                            return Err("maintenance receipt mismatch");
                        }
                    }
                    (Some(MaintenanceOutcome::Unknown), None) => {}
                    _ => return Err("invalid maintenance commitment outcome"),
                }
                let targets = value
                    .targets
                    .as_ref()
                    .ok_or("missing maintenance targets")?;
                validate_target_observations(targets, &expected.intent_sha384)?;
                if targets.iter().map(|v| v.target_node).collect::<Vec<_>>()
                    != expected.intent.target_nodes
                {
                    return Err("incomplete maintenance target observations");
                }
            }
            if command == "maintenance-commit" {
                let completion = value
                    .maintenance_result
                    .as_ref()
                    .ok_or("missing maintenance completion")?;
                completion.receipt.validate()?;
                if completion.receipt.session_id != args[2]
                    || completion.receipt.intent_sha384 != args[3]
                {
                    return Err("maintenance completion mismatch");
                }
                let intent = &completion.receipt.intent;
                let excluded = if completion.receipt.operation
                    == pqc_service::key_lifecycle::Operation::RotateStorage
                {
                    intent
                        .members
                        .iter()
                        .copied()
                        .filter(|id| {
                            *id != intent.initiating_node && !intent.target_nodes.contains(id)
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                if completion.excluded_nodes != excluded {
                    return Err("maintenance exclusion mismatch");
                }
            }
            if command == "maintenance-cancel" {
                let cancellation = value
                    .cancellation
                    .as_ref()
                    .ok_or("missing cancellation observation")?;
                if !cancellation.local_session_closed || cancellation.intent_sha384 != args[3] {
                    return Err("cancellation observation mismatch");
                }
                validate_target_observations(&cancellation.targets, &args[3])?;
            }
        }
        // Server response is only lifecycle state/errors, never key material.
        println!(
            "{}",
            serde_json::to_string(&value).map_err(|_| "invalid operator response")?
        );
        if status.is_success() {
            Ok(())
        } else {
            Err("operator rejected request; see status response")
        }
    })
}
fn main() {
    if let Err(error) = run() {
        eprintln!("control failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod private_output_tests {
    use super::*;

    #[test]
    fn partial_share_set_is_preserved_and_directory_retry_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("shares");
        let shares = shamir::split(&[7; 32], 2, 3).unwrap();
        let mut index = 0;
        let result = save_shares_using(&path, &shares, |target, bytes| {
            index += 1;
            if index == 2 {
                write_private_using(
                    target,
                    bytes,
                    |file, bytes| {
                        file.write_all(&bytes[..4])?;
                        Err(std::io::Error::other("injected second-share write failure"))
                    },
                    sync_parent,
                )
            } else {
                write_private(target, bytes)
            }
        });
        assert!(result.is_err());
        assert_eq!(
            std::fs::read(path.join("share-01.txt")).unwrap(),
            shares[0].encode().as_bytes()
        );
        assert_eq!(std::fs::read(path.join("share-02.txt")).unwrap().len(), 4);
        assert!(!path.join("share-03.txt").exists());
        assert!(save_shares(&path, &shares).is_err());
        assert_eq!(std::fs::read(path.join("share-02.txt")).unwrap().len(), 4);
    }

    #[test]
    fn partial_write_is_retained_and_retry_refuses_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ceremony.json");
        let result = write_private_using(
            &path,
            b"complete artifact",
            |file, bytes| {
                file.write_all(&bytes[..4])?;
                Err(std::io::Error::other("injected write failure"))
            },
            |_| panic!("directory sync must not run after failed persistence"),
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"comp");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"comp");
    }

    #[test]
    fn file_and_directory_sync_failures_preserve_output() {
        let directory = tempfile::tempdir().unwrap();
        for fail_file_sync in [true, false] {
            let path = directory
                .path()
                .join(if fail_file_sync { "file" } else { "directory" });
            let result = write_private_using(
                &path,
                b"retained artifact",
                |file, bytes| {
                    file.write_all(bytes)?;
                    if fail_file_sync {
                        Err(std::io::Error::other("injected file sync failure"))
                    } else {
                        file.sync_all()
                    }
                },
                |_| Err("injected directory sync failure"),
            );
            assert!(result.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"retained artifact");
            assert!(write_private(&path, b"replacement").is_err());
        }
    }

    #[test]
    fn successful_output_is_private_and_existing_symlink_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("artifact");
        write_private(&path, b"original").unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(write_private(&alias, b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert!(std::fs::symlink_metadata(&alias)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}
