use std::{
    fs,
    path::{Path, PathBuf},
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

/// Searches absolute directories in `PATH` for an executable named `name`.
pub fn find_program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|directory| directory.is_absolute())
        .find_map(|directory| {
            let candidate = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            checked_executable(&candidate)
        })
}
