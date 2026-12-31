//! Canonical rooted chain inventory. Normal SQL cannot replace this authority.
use super::{
    successor::{Chain, Effective},
    view::Current,
    FoundingRoot, MAX_BYTES,
};
use crate::cluster::Result;
use rusqlite::{Connection, OptionalExtension};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    revision: u64,
    root_sha384: String,
    chain_sha384: String,
    document: Vec<u8>,
}

impl Stored {
    pub(super) fn chain(&self, root: &FoundingRoot) -> Result<Chain> {
        let pin = root.summary()?.root_sha384;
        if self.root_sha384 != pin {
            return Err("stored membership chain root mismatch");
        }
        let chain = Chain::parse(&self.document, &pin)?;
        if !chain.matches_root(root)? {
            return Err("stored membership chain root document mismatch");
        }
        Ok(chain)
    }
    pub(super) fn replace(&self, db: &Connection, root: &FoundingRoot, next: &Chain) -> Result<()> {
        if db.is_autocommit() {
            return Err("membership chain replacement requires a transaction");
        }
        let effective = next.verify(&self.root_sha384)?;
        if self.revision.checked_add(1) != Some(effective.revision()) || !next.matches_root(root)? {
            return Err("membership chain replacement context mismatch");
        }
        let changed=db.execute("UPDATE cluster_membership_chain SET revision=?1,chain_sha384=?2,document=?3 WHERE singleton=1 AND root_sha384=?4 AND chain_sha384=?5",
            rusqlite::params![effective.revision() as i64,next.digest()?,next.encode()?,self.root_sha384,self.chain_sha384])
            .map_err(|_|"membership chain replacement failed")?;
        if changed != 1 {
            return Err("membership chain replacement inventory mismatch");
        }
        Ok(())
    }
    pub(crate) fn initialize_genesis(db: &Connection, root: &FoundingRoot) -> Result<()> {
        if db.is_autocommit() {
            return Err("membership chain initialization requires a transaction");
        }
        let chain = Chain::founding(root.clone())?;
        let root_sha384 = root.summary()?.root_sha384;
        let document = chain.encode()?;
        db.execute(
            "INSERT INTO cluster_membership_chain VALUES(1,1,0,?1,?2,?3)",
            rusqlite::params![root_sha384, chain.digest()?, document],
        )
        .map_err(|_| "membership chain initialization failed")?;
        Ok(())
    }
    pub(crate) fn load(db: &Connection) -> Result<Option<Self>> {
        if db.is_autocommit() {
            return Err("membership chain read requires a pinned transaction");
        }
        let count: i64 = db
            .query_row("SELECT count(*) FROM cluster_membership_chain", [], |r| {
                r.get(0)
            })
            .map_err(|_| "membership chain inventory unavailable")?;
        if !(0..=1).contains(&count) {
            return Err("invalid membership chain inventory");
        }
        let record = db.query_row("SELECT format,revision,length(root_sha384),length(chain_sha384),length(document),root_sha384,chain_sha384,document FROM cluster_membership_chain WHERE singleton=1",[],|r| {
            if r.get::<_,i64>(0)?!=1 || r.get::<_,i64>(1)?<0 || r.get::<_,i64>(2)?!=96 || r.get::<_,i64>(3)?!=96
                || !(1..=MAX_BYTES as i64).contains(&r.get::<_,i64>(4)?) {return Err(rusqlite::Error::InvalidQuery);}
            Ok(Self {revision:r.get::<_,i64>(1)? as u64,root_sha384:r.get(5)?,chain_sha384:r.get(6)?,document:r.get(7)?})
        }).optional().map_err(|_| "invalid membership chain record")?;
        if record.is_some() != (count == 1) {
            return Err("invalid membership chain singleton");
        }
        if let Some(record) = &record {
            if !super::digest(&record.root_sha384) || !super::digest(&record.chain_sha384) {
                return Err("invalid membership chain digest");
            }
            let chain = Chain::parse(&record.document, &record.root_sha384)?;
            let effective = chain.verify(&record.root_sha384)?;
            if chain.digest()? != record.chain_sha384 || effective.revision() != record.revision {
                return Err("membership chain record binding mismatch");
            }
        }
        Ok(record)
    }
    pub(crate) fn verify(&self, root: &FoundingRoot, view: &Current) -> Result<Effective> {
        let expected = root.summary()?.root_sha384;
        if self.root_sha384 != expected {
            return Err("stored membership chain root mismatch");
        }
        let chain = Chain::parse(&self.document, &expected)?;
        let effective = chain.verify(&expected)?;
        if !chain.matches_root(root)? || effective.current_view() != view {
            return Err("stored membership chain and current view disagree");
        }
        Ok(effective)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Connection, FoundingRoot, Current) {
        let (chain, _, pin) = super::super::successor::tests::fixture(3);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::schema::CLUSTER).unwrap();
        let root = chain.root().clone();
        let current = chain.verify(&pin).unwrap().current_view().clone();
        (db, root, current)
    }
    #[test]
    fn durable_chain_requires_pinned_canonical_singleton_and_independent_root() {
        let (db, root, view) = fixture();
        assert!(Stored::load(&db).is_err());
        assert!(Stored::initialize_genesis(&db, &root).is_err());
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Stored::load(&db).unwrap().is_none());
        Stored::initialize_genesis(&db, &root).unwrap();
        let record = Stored::load(&db).unwrap().unwrap();
        record.verify(&root, &view).unwrap();
        let (_, other, _) = fixture();
        assert!(record.verify(&other, &view).is_err());
        let mut wrong = serde_json::to_value(&view).unwrap();
        wrong["machine_trust_sha384"] = "f".repeat(96).into();
        let wrong: Current = serde_json::from_value(wrong).unwrap();
        assert!(record.verify(&root, &wrong).is_err());
        assert!(Stored::initialize_genesis(&db, &root).is_err());
        assert!(Stored::load(&db).unwrap().unwrap() == record);
    }
    #[test]
    fn durable_chain_binds_revision_digest_and_canonical_document() {
        for statement in ["UPDATE cluster_membership_chain SET revision=1", "UPDATE cluster_membership_chain SET chain_sha384=CASE substr(chain_sha384,1,1) WHEN 'f' THEN 'e'||substr(chain_sha384,2) ELSE 'f'||substr(chain_sha384,2) END",
            "UPDATE cluster_membership_chain SET document=CAST(document||char(10) AS BLOB)"] {
            let (db,root,_)=fixture();db.execute_batch("BEGIN IMMEDIATE").unwrap();Stored::initialize_genesis(&db,&root).unwrap();
            db.execute_batch(statement).unwrap();assert!(Stored::load(&db).is_err(),"{statement}");
        }
        let (db, root, _) = fixture();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        Stored::initialize_genesis(&db, &root).unwrap();
        db.execute_batch("PRAGMA ignore_check_constraints=ON; INSERT INTO cluster_membership_chain SELECT 2,format,revision,root_sha384,chain_sha384,document FROM cluster_membership_chain WHERE singleton=1").unwrap();
        assert!(Stored::load(&db).is_err());
    }
    #[test]
    fn durable_verified_successor_requires_the_exact_matching_view_without_enabling_runtime() {
        let (chain, _, pin) = super::super::successor::tests::replaced(3);
        let root = chain.root();
        let current = chain.verify(&pin).unwrap();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::schema::CLUSTER).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        db.execute(
            "INSERT INTO cluster_membership_chain VALUES(1,1,?1,?2,?3,?4)",
            rusqlite::params![
                current.revision() as i64,
                pin,
                chain.digest().unwrap(),
                chain.encode().unwrap()
            ],
        )
        .unwrap();
        let record = Stored::load(&db).unwrap().unwrap();
        record.verify(root, current.current_view()).unwrap();
        assert!(record
            .verify(root, &Current::genesis(root).unwrap())
            .is_err());
        assert!(current.current_view().require_genesis(root).is_err());
    }
}
