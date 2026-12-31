use std::{io::Write as _, os::unix::fs::{DirBuilderExt as _,OpenOptionsExt as _}};

pub fn config(path:&std::path::Path)->service::integrity::Config {
    let parent=path.parent().unwrap().canonicalize().unwrap();
    let directory=parent.join(".test-machine");
    let scope=format!("test-{}",&service::identity::fingerprint(parent.as_os_str().as_encoded_bytes())[..32]);
    let private=directory.join("machine-private.json");
    let public=directory.join("machine-trust.json");
    if !private.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let audit=service::audit::Recipient::generate().unwrap();
        std::fs::write(directory.join("audit-public.json"),audit.recipient.public_document().unwrap()).unwrap();
        let mut audit_private=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(directory.join("audit-private.json")).unwrap();
        audit_private.write_all(audit.secret_document()).unwrap();
        let generated=service::integrity::generate(&scope,1).unwrap();
        let trust=service::integrity::TrustedKeys {version:1,scope:scope.clone(),keys:vec![generated.public.clone()]};
        for (path,bytes) in [(&private,generated.secret_document().to_vec()),(&public,serde_json::to_vec(&trust).unwrap())] {
            let mut file=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
            file.write_all(&bytes).unwrap();
        }
        let verification=serde_json::json!({"scope":scope,"trusted_keys_file":public});
        let mut file=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(directory.join("verification.json")).unwrap();
        file.write_all(&serde_json::to_vec(&verification).unwrap()).unwrap();
    }
    service::integrity::Config {audit_recipient_file:directory.join("audit-public.json"),scope,node_id:1,secret_key_file:private,trusted_keys_file:public}
}
pub fn identity(path:&std::path::Path)->std::sync::Arc<service::integrity::Identity> {
    std::sync::Arc::new(service::integrity::Identity::load(&config(path)).unwrap())
}
pub fn verification_file(path:&std::path::Path)->std::path::PathBuf {
    config(path).trusted_keys_file.parent().unwrap().join("verification.json")
}

pub fn audit_events(path: &std::path::Path) -> Vec<serde_json::Value> {
    let config=config(path);
    let identity=service::integrity::Identity::load(&config).unwrap();
    let keys=service::audit::RecipientKeys::load(&config.secret_key_file.parent().unwrap().join("audit-private.json")).unwrap();
    let db=rusqlite::Connection::open(path).unwrap();
    let mut query=db.prepare("SELECT event FROM audit ORDER BY sequence").unwrap();
    query.query_map([], |row|row.get::<_,String>(0)).unwrap().map(|row| {
        let event=service::audit::Envelope::parse(row.unwrap().as_bytes()).unwrap();
        serde_json::from_slice(&event.open(identity.verifier(), &keys).unwrap()).unwrap()
    }).collect()
}
