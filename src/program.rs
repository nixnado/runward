use std::{
    fs,
    path::{Component, Path, PathBuf},
};

/// Returns `true` when Unix file metadata has any execute bit set. Always returns `false` on Windows.
pub fn executable(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        let _ = metadata;
        false
    }
}

/// Canonicalizes `candidate` and returns it if it is an absolute path to an executable regular file.
pub fn checked_executable(candidate: &Path) -> Option<PathBuf> {
    if !candidate.is_absolute() {
        return None;
    }
    let resolved = fs::canonicalize(candidate).ok()?;
    let metadata = resolved.metadata().ok()?;
    let runnable = if cfg!(windows) {
        resolved
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    } else {
        executable(&metadata)
    };
    (metadata.is_file() && runnable).then_some(resolved)
}

/// Searches absolute directories in `PATH` for an executable named `name`. The platform's
/// executable suffix is optional. A `name` that is a path rather than a file name is not found.
pub fn find_program(name: &str) -> Option<PathBuf> {
    // Compare the whole name, since components drop a trailing slash or a leading "./".
    let mut parts = Path::new(name).components();
    if !matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(part)), None) if part == name
    ) {
        return None;
    }
    let suffix = std::env::consts::EXE_SUFFIX;
    let has_suffix = Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(std::env::consts::EXE_EXTENSION));
    let file = if has_suffix {
        name.to_owned()
    } else {
        format!("{name}{suffix}")
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|directory| directory.is_absolute())
        .find_map(|directory| checked_executable(&directory.join(&file)))
}
