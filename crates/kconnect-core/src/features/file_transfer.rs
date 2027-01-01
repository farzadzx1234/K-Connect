use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use kconnect_proto::{
    DRIVES_ROOT_PATH, DirEntry, SessionMessage, is_drive_or_absolute_path,
    is_protected_system_write_path, validate_confined_dir_path, validate_confined_relative_path,
    validate_full_drive_path,
};

use crate::error::CoreError;

/// Default file transfer chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Maximum permitted chunk size (1 MiB).
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    // On Windows (Rust 1.75+), `file_type().is_symlink()` detects both IO_REPARSE_TAG_SYMLINK
    // and IO_REPARSE_TAG_MOUNT_POINT (junctions), while permitting benign cloud/OneDrive
    // placeholder reparse tags (IO_REPARSE_TAG_CLOUD_*). `resolve_full_drive_path` also
    // canonicalizes the ancestor and enforces drive-root & protected-write checks.
    meta.file_type().is_symlink()
}

fn sanitize_canonical_windows_path(canonical: &Path, expected_drive: u8) -> Result<String, CoreError> {
    let raw = canonical
        .to_str()
        .ok_or_else(|| CoreError::FileTransfer("non-UTF-8 canonical path rejected".into()))?;
    if raw.starts_with(r"\\?\UNC\")
        || raw.starts_with(r"\\.\")
        || raw.starts_with(r"\??\")
    {
        return Err(CoreError::FileTransfer(
            "UNC or Win32 device namespace canonical path rejected".into(),
        ));
    }

    let clean = if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        let b = stripped.as_bytes();
        if b.len() < 3
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || (b[2] != b'\\' && b[2] != b'/')
        {
            return Err(CoreError::FileTransfer(
                "unsupported verbatim canonical path rejected".into(),
            ));
        }
        stripped
    } else {
        if raw.starts_with(r"\\") || raw.starts_with("//") {
            return Err(CoreError::FileTransfer(
                "UNC canonical path rejected".into(),
            ));
        }
        raw
    };

    let bytes = clean.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(CoreError::FileTransfer(
            "canonical path is not a Windows drive path".into(),
        ));
    }
    if !bytes[0].eq_ignore_ascii_case(&expected_drive) {
        return Err(CoreError::FileTransfer(
            "canonical drive root does not match requested drive".into(),
        ));
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let rest = clean[3..].trim_end_matches(['\\', '/']).replace('/', "\\");
    if rest.is_empty() {
        Ok(format!("{drive}:\\"))
    } else {
        Ok(format!("{drive}:\\{rest}"))
    }
}

/// Enumerate available logical drive roots on Windows using pure `std::fs` metadata probing.
///
/// Returns an empty list on non-Windows targets.
#[must_use]
pub fn list_logical_drives() -> Vec<DirEntry> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if fs::metadata(&root).is_ok_and(|m| m.is_dir()) {
                drives.push(DirEntry {
                    name: root,
                    is_dir: true,
                    size: 0,
                    modified_unix_ms: 0,
                });
            }
        }
        drives
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Validate and canonicalize a full-drive Windows path (`X:\...`) for Channel 5 operations.
///
/// - Validates syntax via `validate_full_drive_path`.
/// - Inspects all existing components (and `.part` target when `for_write` is `true`) with
///   `std::fs::symlink_metadata()` to reject symlinks/reparse points/junctions.
/// - Canonicalizes the deepest existing ancestor via `std::fs::canonicalize()`, strips the
///   verbatim `\\?\` prefix only when followed by `<ASCII letter>:\`, rejects `\\?\UNC\`,
///   `\\.\`, `\??\`, verifies the canonical drive matches the requested drive letter, and
///   rejects canonical protected system write targets when `for_write` is `true`.
pub fn resolve_full_drive_path(raw: &str, for_write: bool) -> Result<PathBuf, CoreError> {
    let normalized = validate_full_drive_path(raw)?;
    let requested_drive = normalized.as_bytes()[0];
    let drive_root = PathBuf::from(&normalized[..3]);

    if fs::symlink_metadata(&drive_root).is_err() {
        return Err(CoreError::FileTransfer(format!(
            "drive root not accessible: {}",
            drive_root.display()
        )));
    }

    let remainder = &normalized[3..];
    let segments: Vec<&str> = if remainder.is_empty() {
        Vec::new()
    } else {
        remainder.split('\\').collect()
    };

    let mut probe = drive_root.clone();
    let mut deepest_existing = drive_root;
    let mut remaining_start = 0usize;

    for (idx, seg) in segments.iter().enumerate() {
        probe.push(seg);
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(CoreError::FileTransfer(
                        "symlink or reparse point rejected".into(),
                    ));
                }
                deepest_existing = probe.clone();
                remaining_start = idx + 1;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(e) => {
                return Err(CoreError::FileTransfer(format!(
                    "cannot inspect path component: {e}"
                )));
            }
        }
    }

    if for_write {
        let part_candidate = PathBuf::from(format!("{normalized}.part"));
        if let Ok(part_meta) = fs::symlink_metadata(&part_candidate)
            && is_symlink_or_reparse(&part_meta)
        {
            return Err(CoreError::FileTransfer(
                "symlink or reparse point on .part staging path rejected".into(),
            ));
        }
    }

    let canonical_ancestor = fs::canonicalize(&deepest_existing)
        .map_err(|e| CoreError::FileTransfer(format!("cannot canonicalize path: {e}")))?;
    let mut canonical_str = sanitize_canonical_windows_path(&canonical_ancestor, requested_drive)?;

    for seg in &segments[remaining_start..] {
        if !canonical_str.ends_with('\\') {
            canonical_str.push('\\');
        }
        canonical_str.push_str(seg);
    }

    if for_write && is_protected_system_write_path(&canonical_str) {
        return Err(CoreError::PermissionDenied(
            "write to protected Windows system directory or boot file is blocked",
        ));
    }

    Ok(PathBuf::from(canonical_str))
}

/// Resolve a relative path strictly inside `share_root`, blocking traversal, reserved Windows
/// device names, ADS colons, and symlink/junction escapes outside `canonical_root`.
pub fn resolve_confined_path(
    share_root: &Path,
    rel_path: &str,
    allow_empty: bool,
) -> Result<PathBuf, CoreError> {
    let segments = if allow_empty {
        validate_confined_dir_path(rel_path)?
    } else {
        validate_confined_relative_path(rel_path)?
    };

    let canonical_root = fs::canonicalize(share_root)
        .map_err(|e| CoreError::FileTransfer(format!("invalid share root: {e}")))?;

    let mut target = canonical_root.clone();
    for seg in &segments {
        target.push(seg);
        // Check intermediate components if they exist to stop symlink/junction escape before creation
        if target.exists() {
            let canon = fs::canonicalize(&target)?;
            if !canon.starts_with(&canonical_root) {
                return Err(CoreError::FileTransfer(
                    "symlink/junction escape outside shared root rejected".into(),
                ));
            }
        }
    }
    Ok(target)
}

fn read_dir_entries(path_label: &str, dir_path: &Path) -> SessionMessage {
    match fs::read_dir(dir_path) {
        Err(e) => SessionMessage::DirListResp {
            path: path_label.to_string(),
            entries: Vec::new(),
            error: Some(e.to_string()),
        },
        Ok(read_dir) => {
            let mut entries = Vec::new();
            for item in read_dir.flatten() {
                if entries.len() >= kconnect_proto::session::MAX_DIR_ENTRIES_PER_MSG {
                    break;
                }
                let Ok(meta) = item.metadata() else {
                    continue;
                };
                let modified_unix_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                entries.push(DirEntry {
                    name: item.file_name().to_string_lossy().into_owned(),
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                    modified_unix_ms,
                });
            }
            entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            SessionMessage::DirListResp {
                path: path_label.to_string(),
                entries,
                error: None,
            }
        }
    }
}

/// List a directory strictly inside `share_root`.
pub fn list_confined_dir(share_root: &Path, rel_path: &str) -> SessionMessage {
    match resolve_confined_path(share_root, rel_path, true) {
        Err(e) => SessionMessage::DirListResp {
            path: rel_path.to_string(),
            entries: Vec::new(),
            error: Some(e.to_string()),
        },
        Ok(dir_path) => read_dir_entries(rel_path, &dir_path),
    }
}

/// List a directory either confined to `share_root` or across logical drives (`"__drives__"` / `X:\...`)
/// when `allow_full_drives` is `true`.
pub fn list_dir_with_scope(
    share_root: &Path,
    path: &str,
    allow_full_drives: bool,
) -> SessionMessage {
    if path == DRIVES_ROOT_PATH {
        if !allow_full_drives {
            return SessionMessage::DirListResp {
                path: path.to_string(),
                entries: Vec::new(),
                error: Some("Full drive access is not enabled by host".into()),
            };
        }
        return SessionMessage::DirListResp {
            path: path.to_string(),
            entries: list_logical_drives(),
            error: None,
        };
    }

    if is_drive_or_absolute_path(path) {
        if !allow_full_drives {
            return SessionMessage::DirListResp {
                path: path.to_string(),
                entries: Vec::new(),
                error: Some("Full drive access is not enabled by host".into()),
            };
        }
        return match resolve_full_drive_path(path, false) {
            Ok(dir_path) => {
                let normalized = validate_full_drive_path(path).unwrap_or_else(|_| path.to_string());
                read_dir_entries(&normalized, &dir_path)
            }
            Err(e) => SessionMessage::DirListResp {
                path: path.to_string(),
                entries: Vec::new(),
                error: Some(e.to_string()),
            },
        };
    }

    list_confined_dir(share_root, path)
}

/// Compute full-file BLAKE3 hash and byte size using streaming I/O.
pub fn hash_file_blake3(path: &Path) -> Result<(u64, [u8; 32]), CoreError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

struct IncomingTransfer {
    final_path: PathBuf,
    part_path: PathBuf,
    expected_size: u64,
    expected_blake3_full: [u8; 32],
    next_offset: u64,
}

struct OutgoingTransfer {
    source_path: PathBuf,
    size: u64,
    chunk_size: u32,
    next_offset: u64,
}

/// Chunked BLAKE3-verified resumable file transfer state machine for Channel 5.
pub struct FileTransferManager {
    share_root: PathBuf,
    incoming: HashMap<u64, IncomingTransfer>,
    outgoing: HashMap<u64, OutgoingTransfer>,
}

impl FileTransferManager {
    pub fn new(share_root: impl AsRef<Path>) -> Self {
        Self {
            share_root: share_root.as_ref().to_path_buf(),
            incoming: HashMap::new(),
            outgoing: HashMap::new(),
        }
    }

    pub fn set_share_root(&mut self, share_root: impl AsRef<Path>) {
        self.share_root = share_root.as_ref().to_path_buf();
    }

    /// Initiate an outbound `FileOffer` for a confined file inside `share_root`.
    pub fn create_offer(
        &mut self,
        transfer_id: u64,
        rel_path: &str,
        chunk_size: u32,
    ) -> Result<SessionMessage, CoreError> {
        self.create_offer_with_scope(transfer_id, rel_path, chunk_size, false)
    }

    /// Initiate an outbound `FileOffer` either confined to `share_root` or from a validated
    /// full-drive path when `allow_full_drives` is `true`.
    pub fn create_offer_with_scope(
        &mut self,
        transfer_id: u64,
        path: &str,
        chunk_size: u32,
        allow_full_drives: bool,
    ) -> Result<SessionMessage, CoreError> {
        if path == DRIVES_ROOT_PATH {
            return Err(CoreError::FileTransfer(
                "cannot transfer virtual drives root".into(),
            ));
        }
        let chunk_size = chunk_size.clamp(4096, MAX_CHUNK_SIZE);
        let (source_path, remote_path) = if is_drive_or_absolute_path(path) {
            if !allow_full_drives {
                return Err(CoreError::PermissionDenied(
                    "full drive access is not enabled",
                ));
            }
            let normalized = validate_full_drive_path(path)?;
            let resolved = resolve_full_drive_path(&normalized, false)?;
            (resolved, normalized)
        } else {
            let resolved = resolve_confined_path(&self.share_root, path, false)?;
            (resolved, path.to_string())
        };

        let meta = fs::symlink_metadata(&source_path)?;
        if is_symlink_or_reparse(&meta) {
            return Err(CoreError::FileTransfer(
                "symlink or reparse point rejected".into(),
            ));
        }
        if meta.is_dir() {
            return Err(CoreError::FileTransfer(
                "cannot transfer a directory as a file".into(),
            ));
        }

        let (size, blake3_full) = hash_file_blake3(&source_path)?;
        self.outgoing.insert(
            transfer_id,
            OutgoingTransfer {
                source_path,
                size,
                chunk_size,
                next_offset: 0,
            },
        );
        Ok(SessionMessage::FileOffer {
            transfer_id,
            remote_path,
            size,
            blake3_full,
            chunk_size,
        })
    }

    /// Handle `FileResumeReq` from receiver and update outgoing read offset.
    pub fn handle_resume_req(&mut self, transfer_id: u64, start_offset: u64) -> Result<(), CoreError> {
        let out = self
            .outgoing
            .get_mut(&transfer_id)
            .ok_or_else(|| CoreError::FileTransfer("unknown outgoing transfer_id".into()))?;
        if start_offset > out.size {
            return Err(CoreError::FileTransfer("resume offset beyond file size".into()));
        }
        out.next_offset = start_offset;
        Ok(())
    }

    /// Read the next `FileChunk` for an outgoing transfer (returns `None` when EOF reached).
    pub fn read_next_chunk(&mut self, transfer_id: u64) -> Result<Option<SessionMessage>, CoreError> {
        let out = self
            .outgoing
            .get_mut(&transfer_id)
            .ok_or_else(|| CoreError::FileTransfer("unknown outgoing transfer_id".into()))?;
        if out.next_offset >= out.size {
            return Ok(None);
        }
        let mut file = File::open(&out.source_path)?;
        file.seek(SeekFrom::Start(out.next_offset))?;
        let remaining = (out.size - out.next_offset).min(u64::from(out.chunk_size)) as usize;
        let mut data = vec![0u8; remaining];
        file.read_exact(&mut data)?;
        let blake3_chunk = *blake3::hash(&data).as_bytes();
        let offset = out.next_offset;
        out.next_offset = out.next_offset.saturating_add(remaining as u64);
        Ok(Some(SessionMessage::FileChunk {
            transfer_id,
            offset,
            blake3_chunk,
            data,
        }))
    }

    /// Accept an incoming `FileOffer`, validate destination path strictly inside `share_root`,
    /// inspect existing `.part` file for resume, and return `FileResumeReq` (or immediate `FileAck` for a complete file).
    pub fn accept_offer(
        &mut self,
        transfer_id: u64,
        remote_path: &str,
        size: u64,
        blake3_full: [u8; 32],
    ) -> Result<SessionMessage, CoreError> {
        self.accept_offer_with_scope(transfer_id, remote_path, size, blake3_full, false)
    }

    /// Accept an incoming `FileOffer` either strictly confined to `share_root` (`allow_full_drives = false`)
    /// or targeting a validated, non-system full-drive destination (`allow_full_drives = true`).
    pub fn accept_offer_with_scope(
        &mut self,
        transfer_id: u64,
        remote_path: &str,
        size: u64,
        blake3_full: [u8; 32],
        allow_full_drives: bool,
    ) -> Result<SessionMessage, CoreError> {
        if remote_path == DRIVES_ROOT_PATH {
            return Err(CoreError::FileTransfer(
                "cannot write to virtual drives root".into(),
            ));
        }

        let final_path = if is_drive_or_absolute_path(remote_path) {
            if !allow_full_drives {
                return Err(CoreError::PermissionDenied(
                    "full drive access is not enabled",
                ));
            }
            resolve_full_drive_path(remote_path, true)?
        } else {
            resolve_confined_path(&self.share_root, remote_path, false)?
        };

        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if is_symlink_or_reparse(&meta) {
                return Err(CoreError::FileTransfer(
                    "destination symlink or reparse point rejected".into(),
                ));
            }
            if meta.is_dir() {
                return Err(CoreError::FileTransfer(
                    "destination path is a directory".into(),
                ));
            }
        }

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let part_name = format!(
            "{}.part",
            final_path
                .file_name()
                .ok_or_else(|| CoreError::FileTransfer("missing filename".into()))?
                .to_string_lossy()
        );
        let part_path = final_path.with_file_name(part_name);

        let existing_len = match fs::symlink_metadata(&part_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(CoreError::FileTransfer(
                        "staging .part symlink or reparse point rejected".into(),
                    ));
                }
                if meta.len() <= size { meta.len() } else { 0 }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(CoreError::Io(e)),
        };

        if existing_len == 0 {
            File::create(&part_path)?;
        }

        // A crash can leave a complete staging file before the final rename.
        // Requesting a resume at EOF would leave both peers waiting for an ACK.
        if existing_len == size {
            self.incoming.remove(&transfer_id);
            let (_, actual_hash) = hash_file_blake3(&part_path)?;
            let verified_ok = actual_hash == blake3_full;
            if verified_ok {
                fs::rename(&part_path, &final_path)?;
            } else {
                let _ = fs::remove_file(&part_path);
            }
            return Ok(SessionMessage::FileAck {
                transfer_id,
                next_offset: size,
                complete: true,
                verified_ok,
            });
        }

        self.incoming.insert(
            transfer_id,
            IncomingTransfer {
                final_path,
                part_path,
                expected_size: size,
                expected_blake3_full: blake3_full,
                next_offset: existing_len,
            },
        );

        Ok(SessionMessage::FileResumeReq {
            transfer_id,
            start_offset: existing_len,
        })
    }

    /// Verify and append one `FileChunk` to `<target>.part`; upon reaching `expected_size`,
    /// verifies full-file `blake3_full` before atomically renaming `.part` -> final destination.
    pub fn handle_chunk(
        &mut self,
        transfer_id: u64,
        offset: u64,
        blake3_chunk: [u8; 32],
        data: &[u8],
    ) -> Result<SessionMessage, CoreError> {
        let state = self
            .incoming
            .get_mut(&transfer_id)
            .ok_or_else(|| CoreError::FileTransfer("unknown incoming transfer_id".into()))?;

        if offset != state.next_offset {
            return Err(CoreError::FileTransfer(format!(
                "unexpected chunk offset {offset}, expected {}",
                state.next_offset
            )));
        }
        let end_offset = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| CoreError::FileTransfer("offset overflow".into()))?;
        if end_offset > state.expected_size {
            return Err(CoreError::FileTransfer("chunk exceeds declared file size".into()));
        }

        let actual_chunk_hash = *blake3::hash(data).as_bytes();
        if actual_chunk_hash != blake3_chunk {
            return Err(CoreError::FileTransfer("chunk BLAKE3 mismatch".into()));
        }

        let mut file = OpenOptions::new().write(true).open(&state.part_path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        file.flush()?;
        state.next_offset = end_offset;

        if state.next_offset < state.expected_size {
            return Ok(SessionMessage::FileAck {
                transfer_id,
                next_offset: state.next_offset,
                complete: false,
                verified_ok: true,
            });
        }

        // Complete: verify full-file BLAKE3 before atomic rename!
        let finished = self
            .incoming
            .remove(&transfer_id)
            .ok_or_else(|| CoreError::FileTransfer("missing transfer state".into()))?;
        let (_, full_hash) = hash_file_blake3(&finished.part_path)?;
        let verified_ok = full_hash == finished.expected_blake3_full;
        if verified_ok {
            fs::rename(&finished.part_path, &finished.final_path)?;
        } else {
            let _ = fs::remove_file(&finished.part_path);
        }

        Ok(SessionMessage::FileAck {
            transfer_id,
            next_offset: finished.next_offset,
            complete: true,
            verified_ok,
        })
    }

    pub fn cancel(&mut self, transfer_id: u64) {
        if let Some(inc) = self.incoming.remove(&transfer_id) {
            let _ = fs::remove_file(inc.part_path);
        }
        self.outgoing.remove(&transfer_id);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn resolve_full_drive_path_accepts_system_drive_and_rejects_protected_write() {
        let drives = list_logical_drives();
        assert!(!drives.is_empty(), "expected at least one logical drive on Windows");
        let root = &drives[0].name;
        let resolved = resolve_full_drive_path(root, false).expect("root drive should resolve for read");
        assert!(resolved.is_dir());

        // Protected OS write path must remain blocked even when full_drive_access is enabled.
        let win_target = format!("{root}Windows\\System32\\kconnect_blocked_test.bin");
        assert!(resolve_full_drive_path(&win_target, true).is_err());
    }
}
