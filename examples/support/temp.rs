use std::{
    fs, io,
    path::{Component, Path},
};

/// Verify that a temporary directory resolves to the expected
/// scratch directory or one of its descendants.
pub fn verify_directory(expected: &Path, candidate: &Path) -> io::Result<bool> {
    if !expected.is_absolute() || !candidate.is_absolute() {
        return Ok(false);
    }

    // Reject explicit traversal before filesystem normalization.
    if candidate
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Ok(false);
    }

    let root = fs::canonicalize(expected)?;
    let resolved = fs::canonicalize(candidate)?;

    // Component-aware comparison prevents sibling-prefix matches.
    if !resolved.starts_with(&root) {
        return Ok(false);
    }

    Ok(fs::metadata(&resolved)?.is_dir())
}
