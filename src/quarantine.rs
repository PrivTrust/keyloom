//! Fail closed before opening live state inside an unpublished migration graph.
use std::path::{Path, PathBuf};
pub(crate) const MARKER: &str = ".keyloom-staging";
pub(crate) fn reject(path: &Path) -> Result<(), &'static str> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| "staging path custody unavailable")?
            .join(path)
    };
    let mut probe: PathBuf = absolute;
    let resolved = loop {
        match std::fs::canonicalize(&probe) {
            Ok(real) => break real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !probe.pop() {
                    return Err("staging path custody unavailable");
                }
            }
            Err(_) => return Err("staging path custody unavailable"),
        }
    };
    let directory = if resolved.is_dir() {
        resolved.as_path()
    } else {
        resolved
            .parent()
            .ok_or("staging path custody unavailable")?
    };
    for parent in directory.ancestors() {
        match std::fs::symlink_metadata(parent.join(MARKER)) {
            Ok(_) => return Err("quarantined staging paths cannot serve live state"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("staging marker custody unavailable"),
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quarantine_covers_existing_missing_and_directory_alias_paths() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        let file = staged.join("data");
        std::fs::write(&file, b"data").unwrap();
        assert!(reject(&file).is_ok());
        std::fs::write(
            staged.join(MARKER),
            b"incomplete marker still blocks admission",
        )
        .unwrap();
        assert!(reject(&file).is_err());
        assert!(reject(&staged.join("missing/subdirectory/data")).is_err());
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&staged, &alias).unwrap();
        assert!(reject(&alias.join("data")).is_err());
        assert!(reject(&root.path().join("ordinary-new")).is_ok());
    }
}
