//! Host-side backup ceremonies and offline fresh-directory recovery.
use super::*;
fn artifact(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "backup file unavailable")?;
    let metadata = file.metadata().map_err(|_| "backup file unavailable")?;
    if !metadata.is_file()
        || metadata.len() > pqc_service::backup::MAX_BYTES as u64
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err("backup must be a private bounded regular file");
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take((pqc_service::backup::MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "backup read failed")?;
    if raw.len() > pqc_service::backup::MAX_BYTES {
        return Err("backup exceeds size limit");
    }
    Ok(raw)
}
pub(super) fn command(args: &[String]) -> Result<bool, &'static str> {
    let command = args[0].as_str();
    if !command.starts_with("backup-") {
        return Ok(false);
    }
    if command == "backup-inspect" {
        if args.len() != 2 {
            return Err("usage: backup-inspect BACKUP_FILE");
        }
        let h = pqc_service::backup::inspect(&artifact(Path::new(&args[1]))?)?;
        println!(
            "{}",
            serde_json::json!({"header":h,"authenticated":false,"restore_verified":false})
        );
        return Ok(true);
    }
    if command == "backup-restore" {
        if args.len() < 7 || args[4] != "--old-cluster-fenced" {
            return Err("usage: backup-restore SERVER_CONFIG BACKUP_FILE NEW_DIRECTORY --old-cluster-fenced SHARE_FILE SHARE_FILE...");
        }
        let encoded = std::fs::read(&args[1]).map_err(|_| "server configuration unavailable")?;
        let mut value: serde_json::Value =
            serde_json::from_slice(&encoded).map_err(|_| "invalid server configuration")?;
        let config: pqc_service::configuration::Service =
            serde_json::from_slice(&encoded).map_err(|_| "invalid server configuration")?;
        let shares = args[5..]
            .iter()
            .map(|p| read_share(Path::new(p)))
            .collect::<Result<Vec<_>, _>>()?;
        let destination = Path::new(&args[3]);
        if !destination.is_absolute() {
            return Err("restore destination must be absolute");
        }
        let header = pqc_service::backup::restore(
            &config,
            &artifact(Path::new(&args[2]))?,
            &shares,
            destination,
            true,
        )?;
        value["database"] = destination
            .join("state.sqlite")
            .to_string_lossy()
            .into_owned()
            .into();
        value["socket"] = destination
            .join("customer.sock")
            .to_string_lossy()
            .into_owned()
            .into();
        value["operator_socket"] = destination
            .join("operator.sock")
            .to_string_lossy()
            .into_owned()
            .into();
        if config.cluster.is_some() {
            value["cluster"]["directory"] = destination
                .join("raft")
                .to_string_lossy()
                .into_owned()
                .into();
        }
        write_private(
            &destination.join("server.json"),
            &serde_json::to_vec_pretty(&value).map_err(|_| "recovery configuration unavailable")?,
        )?;
        println!(
            "{}",
            serde_json::json!({"backup_id":header.backup_id,"result":"restored_sealed","configuration":destination.join("server.json"),"customer_traffic_allowed":false})
        );
        return Ok(true);
    }
    let valid = match command {
        "backup-start" | "backup-status" => args.len() == 2,
        "backup-share" => args.len() == 5,
        "backup-export" => args.len() == 5,
        "backup-cancel" => args.len() == 4,
        _ => false,
    };
    if !valid {
        return Err("usage: backup-start|backup-status OPERATOR_CONFIG | backup-share OPERATOR_CONFIG SESSION_ID INTENT_SHA384 SHARE_FILE | backup-export OPERATOR_CONFIG SESSION_ID INTENT_SHA384 NEW_BACKUP_FILE | backup-cancel OPERATOR_CONFIG SESSION_ID INTENT_SHA384");
    }
    let config: Config = serde_json::from_slice(
        &std::fs::read(&args[1]).map_err(|_| "operator configuration unavailable")?,
    )
    .map_err(|_| "invalid operator configuration")?;
    let token = secret(
        config
            .operator_token_file
            .as_deref()
            .ok_or("operator credential required")?,
    )?;
    if token.is_empty() || !token.iter().all(|b| b.is_ascii_graphic()) {
        return Err("invalid operator credential");
    }
    let authorization = Zeroizing::new(format!(
        "Bearer {}",
        std::str::from_utf8(&token).map_err(|_| "invalid operator credential")?
    ));
    let mut payload = serde_json::json!({});
    if args.len() >= 4 {
        payload = serde_json::json!({"session_id":args[2],"intent_sha384":args[3]});
    }
    if command == "backup-share" {
        let share = read_share(Path::new(&args[4]))?;
        let encoded = share.encode();
        payload["share"] = encoded.as_str().into();
    }
    let encoded =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| "backup request unavailable")?);
    // Clear the additional JSON-owned share string before transport.
    if let Some(object) = payload.as_object_mut() {
        if let Some(serde_json::Value::String(mut share)) = object.remove("share") {
            use zeroize::Zeroize;
            share.zeroize();
        }
    }
    let route = match command {
        "backup-start" => "backup/start",
        "backup-status" => "backup/status",
        "backup-share" => "backup/share",
        "backup-export" => "backup/export",
        _ => "backup/cancel",
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "client runtime unavailable")?;
    let (status, body) = runtime.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(35),
            exchange(
                &config.operator_socket,
                if command == "backup-status" {
                    "GET"
                } else {
                    "POST"
                },
                route,
                &encoded,
                Some(&authorization),
            ),
        )
        .await
        .map_err(|_| "backup timeout; inspect status before starting a new ceremony")?
    })?;
    if !status.is_success() {
        return Err("backup request refused; inspect operator status and approvals");
    }
    if command == "backup-export" {
        let header = pqc_service::backup::inspect(&body)?;
        if header.backup_id != args[2] {
            return Err("backup receipt differs from requested session");
        }
        write_private(Path::new(&args[4]), &body)?;
        println!(
            "{}",
            serde_json::json!({"backup_id":header.backup_id,"result":"backup_written","bytes":body.len(),"sha384":pqc_service::identity::fingerprint(&body)})
        );
    } else {
        let reply: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| "invalid backup response")?;
        if reply["api_version"] != "v1" {
            return Err("unsupported backup response");
        }
        println!("{}", reply);
    }
    Ok(true)
}
