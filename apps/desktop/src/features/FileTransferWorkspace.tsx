import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  File,
  Folder,
  FolderSync,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "../lib/i18n";
import type { SessionState } from "../lib/types";
import {
  featuresApi,
  formatBytes,
  type DirEntryDto,
  type FileTransferItemDto,
} from "./api";

interface FileTransferWorkspaceProps {
  session: SessionState;
  compact?: boolean;
}

const DRIVES_ROOT = "__drives__";

function isDrivePath(path: string): boolean {
  return path === DRIVES_ROOT || /^[A-Za-z]:(?:[\\/]|$)/.test(path);
}

function joinPath(base: string, name: string): string {
  if (base === DRIVES_ROOT) return name;
  if (!base) return name;
  if (/^[A-Za-z]:/.test(base)) {
    const normBase = base.replace(/\//g, "\\");
    return normBase.endsWith("\\") ? `${normBase}${name}` : `${normBase}\\${name}`;
  }
  return `${base}/${name}`;
}

function parentPath(path: string): string {
  if (!path || path === DRIVES_ROOT) return "";
  if (/^[A-Za-z]:[\\/]?$/.test(path)) return DRIVES_ROOT;
  if (/^[A-Za-z]:[\\/]/.test(path)) {
    const norm = path.replace(/\//g, "\\").replace(/\\+$/, "");
    const idx = norm.lastIndexOf("\\");
    if (idx <= 2) {
      return `${norm.slice(0, 2)}\\`;
    }
    return norm.slice(0, idx);
  }
  const idx = path.lastIndexOf("/");
  return idx > 0 ? path.slice(0, idx) : "";
}

function buildBreadcrumbs(path: string, drivesLabel: string): Array<{ label: string; path: string }> {
  if (!path) return [];
  if (path === DRIVES_ROOT) {
    return [{ label: drivesLabel, path: DRIVES_ROOT }];
  }
  if (/^[A-Za-z]:[\\/]/.test(path)) {
    const norm = path.replace(/\//g, "\\").replace(/\\+$/, "");
    const drive = `${norm.slice(0, 2)}\\`;
    const rest = norm.slice(3);
    const crumbs = [{ label: drive, path: drive }];
    if (rest) {
      let acc = drive;
      for (const part of rest.split("\\").filter(Boolean)) {
        acc = acc.endsWith("\\") ? `${acc}${part}` : `${acc}\\${part}`;
        crumbs.push({ label: part, path: acc });
      }
    }
    return crumbs;
  }
  const parts = path.split("/").filter(Boolean);
  const crumbs: Array<{ label: string; path: string }> = [];
  let acc = "";
  for (const part of parts) {
    acc = acc ? `${acc}/${part}` : part;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

function driveMatchesPath(driveName: string, currentPath: string): boolean {
  if (!currentPath || currentPath === DRIVES_ROOT) return false;
  return currentPath.toUpperCase().startsWith(driveName.slice(0, 2).toUpperCase());
}

export function FileTransferWorkspace({ session, compact = false }: FileTransferWorkspaceProps) {
  const { lang, dir } = useI18n();
  const isFa = lang === "fa";
  const UpChevron = dir === "rtl" ? ChevronRight : ChevronLeft;
  const CrumbChevron = dir === "rtl" ? ChevronLeft : ChevronRight;

  const [localPath, setLocalPath] = useState("");
  const [localEntries, setLocalEntries] = useState<DirEntryDto[]>([]);
  const [localDrives, setLocalDrives] = useState<DirEntryDto[]>([]);
  const [localRoot, setLocalRoot] = useState(isFa ? "پوشه اشتراک‌گذاری" : "Shared Folder");
  const [localError, setLocalError] = useState<string | null>(null);

  const [remotePath, setRemotePath] = useState("");
  const [remoteEntries, setRemoteEntries] = useState<DirEntryDto[]>([]);
  const [remoteDrives, setRemoteDrives] = useState<DirEntryDto[]>([]);
  const [remoteError, setRemoteError] = useState<string | null>(null);
  const [loadingRemote, setLoadingRemote] = useState(false);
  const remotePathRef = useRef("");
  const localReqSeqRef = useRef(0);
  const remoteReqSeqRef = useRef(0);
  const prevFullDriveRef = useRef(false);

  const [transfers, setTransfers] = useState<FileTransferItemDto[]>([]);
  const [actionError, setActionError] = useState<string | null>(null);

  const isSessionActive = session.state === "active";
  const canFileTransfer = isSessionActive && (session.permissions?.file_transfer ?? false);
  const remoteFullDriveAccess =
    canFileTransfer && (session.permissions?.full_drive_access ?? false);
  const canTransferHere =
    canFileTransfer && localPath !== DRIVES_ROOT && remotePath !== DRIVES_ROOT;

  useEffect(() => {
    remotePathRef.current = remotePath;
  }, [remotePath]);

  const refreshLocal = useCallback(async (dirPath: string) => {
    const reqId = ++localReqSeqRef.current;
    setLocalError(null);
    try {
      const res = await featuresApi.listLocalDir(dirPath);
      if (reqId !== localReqSeqRef.current) return;
      setLocalPath(res.path);
      setLocalEntries(res.entries);
      if (dirPath === DRIVES_ROOT && !res.error) {
        setLocalDrives(res.entries.filter((e) => e.is_dir));
      }
      if (res.root_display) setLocalRoot(res.root_display);
      if (res.error) setLocalError(res.error);
    } catch (err) {
      if (reqId !== localReqSeqRef.current) return;
      setLocalError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const refreshRemote = useCallback(
    async (dirPath: string) => {
      if (!canFileTransfer) return;
      const reqId = ++remoteReqSeqRef.current;
      setLoadingRemote(true);
      setRemoteError(null);
      try {
        const res = await featuresApi.listRemoteDir(dirPath);
        if (reqId !== remoteReqSeqRef.current) return;
        remotePathRef.current = res.path;
        setRemotePath(res.path);
        setRemoteEntries(res.entries);
        if (dirPath === DRIVES_ROOT && !res.error) {
          setRemoteDrives(res.entries.filter((e) => e.is_dir));
        }
        if (res.error) setRemoteError(res.error);
      } catch (err) {
        if (reqId !== remoteReqSeqRef.current) return;
        setRemoteError(err instanceof Error ? err.message : String(err));
      } finally {
        if (reqId === remoteReqSeqRef.current) {
          setLoadingRemote(false);
        }
      }
    },
    [canFileTransfer]
  );

  useEffect(() => {
    void refreshLocal("");
    void featuresApi
      .listLocalDir(DRIVES_ROOT)
      .then((res) => {
        if (!res.error) {
          setLocalDrives(res.entries.filter((e) => e.is_dir));
        }
      })
      .catch(() => {});
    void featuresApi.listFileTransfers().then(setTransfers).catch(() => {});
  }, [refreshLocal]);

  useEffect(() => {
    if (!canFileTransfer) {
      prevFullDriveRef.current = false;
      remotePathRef.current = "";
      setRemoteEntries([]);
      setRemoteDrives([]);
      setRemotePath("");
      setRemoteError(null);
      return;
    }

    if (!remoteFullDriveAccess) {
      prevFullDriveRef.current = false;
      setRemoteDrives([]);
      if (!remotePathRef.current || isDrivePath(remotePathRef.current)) {
        remotePathRef.current = "";
        setRemotePath("");
        void refreshRemote("");
      }
      return;
    }

    const justEnabledDrives = !prevFullDriveRef.current;
    prevFullDriveRef.current = true;

    if (
      (justEnabledDrives && (!remotePathRef.current || remotePathRef.current === DRIVES_ROOT)) ||
      !remotePathRef.current
    ) {
      void refreshRemote(DRIVES_ROOT);
      return;
    }

    let cancelled = false;
    featuresApi
      .listRemoteDir(DRIVES_ROOT)
      .then((res) => {
        if (cancelled) return;
        if (!res.error) {
          setRemoteDrives(res.entries.filter((e) => e.is_dir));
        } else {
          setRemoteError(res.error);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setRemoteDrives([]);
          setRemoteError(err instanceof Error ? err.message : String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [canFileTransfer, remoteFullDriveAccess, refreshRemote]);

  useEffect(() => {
    let unsub: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onFileProgress: (item) => {
          setTransfers((prev) => {
            const next = prev.filter((t) => t.transfer_id !== item.transfer_id);
            return [item, ...next];
          });
          if (item.status === "verified") {
            void refreshLocal(localPath);
            if (canFileTransfer) void refreshRemote(remotePath);
          }
        },
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});
    return () => {
      unsub?.();
    };
  }, [canFileTransfer, localPath, refreshLocal, refreshRemote, remotePath]);

  const handleUpload = async (entry: DirEntryDto) => {
    if (localPath === DRIVES_ROOT || remotePath === DRIVES_ROOT) return;
    setActionError(null);
    const srcRel = joinPath(localPath, entry.name);
    const dstRel = joinPath(remotePath, entry.name);
    try {
      await featuresApi.startFileTransfer({
        remotePath: dstRel,
        localPath: srcRel,
        direction: "upload",
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDownload = async (entry: DirEntryDto) => {
    if (localPath === DRIVES_ROOT || remotePath === DRIVES_ROOT) return;
    setActionError(null);
    const srcRel = joinPath(remotePath, entry.name);
    const dstRel = joinPath(localPath, entry.name);
    try {
      await featuresApi.startFileTransfer({
        remotePath: srcRel,
        localPath: dstRel,
        direction: "download",
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const sharedFolderLabel = isFa ? "پوشه اشتراکی" : "Shared Folder";
  const drivesLabel = isFa ? "درایوها" : "Drives";
  const localBreadcrumbs = buildBreadcrumbs(localPath, drivesLabel);
  const remoteBreadcrumbs = buildBreadcrumbs(remotePath, drivesLabel);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {actionError && (
        <div
          className="matte-cell"
          role="alert"
          style={{
            padding: "8px 12px",
            borderColor: "var(--red-fill)",
            color: "var(--status-red-fg)",
            display: "flex",
            alignItems: "center",
            gap: 8,
          }}
        >
          <AlertCircle size={15} />
          <span>{actionError}</span>
        </div>
      )}

      {/* Dual-Pane Confined File Browser */}
      <div
        className={compact ? undefined : "grid-2"}
        style={compact ? { display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: 12, minWidth: 0 } : { minWidth: 0 }}
      >
        {/* Local Pane */}
        <section className="matte-card" style={{ padding: 14, minWidth: 0, maxWidth: "100%", overflow: "hidden" }} aria-label={isFa ? "فایل‌های محلی" : "Local Shared Files"}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              marginBottom: 10,
              minWidth: 0,
            }}
          >
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontWeight: 600 }}>
                {isFa ? "پوشه اشتراک‌گذاری محلی" : "Local Shared Root"}
              </div>
              <div
                className="secondary-text mono"
                dir="ltr"
                title={localPath ? localPath : localRoot}
                style={{
                  fontSize: 11,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                  maxWidth: "100%",
                  textAlign: isFa ? "right" : "left",
                  unicodeBidi: "isolate",
                }}
              >
                {localPath === DRIVES_ROOT
                  ? drivesLabel
                  : localPath
                  ? isDrivePath(localPath)
                    ? localPath
                    : `/${localPath}`
                  : localRoot}
              </div>
            </div>
            <div style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
              {localPath && (
                <button
                  type="button"
                  className="btn btn-secondary btn-icon"
                  onClick={() => void refreshLocal(parentPath(localPath))}
                  aria-label={isFa ? "پوشه بالاتر" : "Local parent folder"}
                  title={isFa ? "پوشه بالاتر" : "Up one folder"}
                >
                  <UpChevron size={15} />
                </button>
              )}
              <button
                type="button"
                className="btn btn-secondary btn-icon"
                onClick={() => void refreshLocal(localPath)}
                aria-label={isFa ? "به‌روزرسانی" : "Refresh local folder"}
                title={isFa ? "به‌روزرسانی" : "Refresh"}
              >
                <RefreshCw size={14} />
              </button>
            </div>
          </div>

          {/* Local Drives Bar */}
          <div className="kc-drive-bar" role="group" aria-label={isFa ? "درایوها و پوشه محلی" : "Local drives"}>
            <button
              type="button"
              className={`kc-drive-chip${!isDrivePath(localPath) ? " is-active" : ""}`}
              aria-pressed={!isDrivePath(localPath)}
              onClick={() => void refreshLocal("")}
            >
              <Folder size={12} aria-hidden="true" />
              <span>{sharedFolderLabel}</span>
            </button>
            <button
              type="button"
              className={`kc-drive-chip${localPath === DRIVES_ROOT ? " is-active" : ""}`}
              aria-pressed={localPath === DRIVES_ROOT}
              onClick={() => void refreshLocal(DRIVES_ROOT)}
            >
              <HardDrive size={12} aria-hidden="true" />
              <span>{drivesLabel}</span>
            </button>
            {localDrives.map((drive) => {
              const active = driveMatchesPath(drive.name, localPath);
              return (
                <button
                  key={drive.name}
                  type="button"
                  className={`kc-drive-chip${active ? " is-active" : ""}`}
                  aria-pressed={active}
                  onClick={() => void refreshLocal(drive.name)}
                >
                  <HardDrive size={12} aria-hidden="true" />
                  <span className="mono" dir="ltr" style={{ unicodeBidi: "isolate" }}>
                    {drive.name}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Local Breadcrumb Bar */}
          {localPath && (
            <div
              className="kc-breadcrumb-bar"
              dir={isDrivePath(localPath) ? "ltr" : dir}
              aria-label={isFa ? "مسیر فعلی محلی" : "Local breadcrumb"}
            >
              {isDrivePath(localPath) ? (
                localPath !== DRIVES_ROOT && (
                  <button
                    type="button"
                    className="kc-breadcrumb-btn"
                    onClick={() => void refreshLocal(DRIVES_ROOT)}
                  >
                    <HardDrive size={11} aria-hidden="true" />
                    <span>{drivesLabel}</span>
                  </button>
                )
              ) : (
                <button
                  type="button"
                  className="kc-breadcrumb-btn"
                  onClick={() => void refreshLocal("")}
                >
                  <Folder size={11} aria-hidden="true" />
                  <span>{sharedFolderLabel}</span>
                </button>
              )}
              {localBreadcrumbs.map((crumb, idx) => {
                const isLast = idx === localBreadcrumbs.length - 1;
                const showLeadingSep = isDrivePath(localPath) ? localPath !== DRIVES_ROOT : true;
                return (
                  <span
                    key={crumb.path}
                    style={{ display: "inline-flex", alignItems: "center", gap: 3, minWidth: 0, maxWidth: "100%" }}
                  >
                    {(idx > 0 || showLeadingSep) && (
                      isDrivePath(localPath) ? (
                        <ChevronRight size={11} style={{ color: "var(--label-3)", flexShrink: 0 }} aria-hidden="true" />
                      ) : (
                        <CrumbChevron size={11} style={{ color: "var(--label-3)", flexShrink: 0 }} aria-hidden="true" />
                      )
                    )}
                    <button
                      type="button"
                      className={`kc-breadcrumb-btn${isLast ? " is-current" : ""}`}
                      onClick={() => void refreshLocal(crumb.path)}
                    >
                      <span className={isDrivePath(localPath) ? "mono" : undefined}>{crumb.label}</span>
                    </button>
                  </span>
                );
              })}
            </div>
          )}

          {localError && (
            <div className="secondary-text" style={{ color: "var(--status-red-fg)", marginBottom: 6 }}>
              {localError}
            </div>
          )}

          <div
            className="matte-cell"
            style={{
              maxHeight: compact ? 160 : 240,
              overflowY: "auto",
              opacity: loadingRemote && remoteEntries.length > 0 ? 0.72 : 1,
              transition: "opacity 120ms ease",
            }}
          >
            {localEntries.length === 0 ? (
              <div
                className="secondary-text"
                style={{ padding: 16, textAlign: "center", whiteSpace: "normal", overflowWrap: "anywhere", lineHeight: 1.6 }}
              >
                {isFa
                  ? "پوشه خالی است. برای انتقال فایل، آن را در پوشه اشتراک‌گذاری یا درایو انتخابی قرار دهید."
                  : "Folder is empty. Select a drive or place files inside your Shared Root directory."}
              </div>
            ) : (
              localEntries.map((entry, idx) => (
                <div
                  key={entry.name}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "7px 10px",
                    borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                  }}
                >
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{
                      flex: 1,
                      justifyContent: "flex-start",
                      padding: "2px 6px",
                      minHeight: 28,
                      overflow: "hidden",
                    }}
                    disabled={!entry.is_dir}
                    onClick={() => void refreshLocal(joinPath(localPath, entry.name))}
                  >
                    {entry.is_dir ? (
                      localPath === DRIVES_ROOT ? (
                        <HardDrive size={14} style={{ color: "var(--accent-text)", flexShrink: 0 }} />
                      ) : (
                        <Folder size={14} style={{ color: "var(--accent)", flexShrink: 0 }} />
                      )
                    ) : (
                      <File size={14} style={{ color: "var(--label-2)", flexShrink: 0 }} />
                    )}
                    <span
                      dir={isDrivePath(localPath) ? "ltr" : undefined}
                      className={localPath === DRIVES_ROOT ? "mono" : undefined}
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        unicodeBidi: "isolate",
                      }}
                    >
                      {entry.name}
                    </span>
                  </button>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                    {!entry.is_dir && (
                      <span className="secondary-text mono" style={{ fontSize: 11 }}>
                        {formatBytes(entry.size)}
                      </span>
                    )}
                    {!entry.is_dir && canTransferHere && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ minHeight: 28, fontSize: 12, padding: "0 8px" }}
                        onClick={() => void handleUpload(entry)}
                        title={isFa ? `ارسال ${entry.name}` : `Upload ${entry.name}`}
                      >
                        <ArrowUp size={13} />
                        <span>{isFa ? "ارسال" : "Upload"}</span>
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Remote Pane */}
        <section className="matte-card" style={{ padding: 14, minWidth: 0, maxWidth: "100%", overflow: "hidden" }} aria-label={isFa ? "فایل‌های دستگاه مقصد" : "Remote Shared Files"}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              marginBottom: 10,
              minWidth: 0,
            }}
          >
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
                <span>{isFa ? "فایل‌های دستگاه مقصد" : "Remote Peer Files"}</span>
                {loadingRemote && (
                  <span className="secondary-text" style={{ fontSize: 11, fontWeight: 500 }}>
                    {isFa ? "در حال بارگذاری…" : "Loading…"}
                  </span>
                )}
              </div>
              <div className="secondary-text" style={{ fontSize: 11.5 }}>
                {canFileTransfer ? (
                  <span
                    className="mono"
                    dir="ltr"
                    style={{
                      display: "inline-block",
                      maxWidth: "100%",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      unicodeBidi: "isolate",
                    }}
                  >
                    {remotePath === DRIVES_ROOT
                      ? drivesLabel
                      : isDrivePath(remotePath)
                      ? remotePath
                      : `/${remotePath}`}
                  </span>
                ) : isSessionActive ? (
                  isFa ? "مجوز انتقال فایل غیرفعال است" : "File transfer permission disabled"
                ) : isFa ? (
                  "برای مرور فایل‌های مقصد، ابتدا به دستگاه متصل شوید"
                ) : (
                  "Connect to a peer to browse remote files"
                )}
              </div>
            </div>
            <div style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
              {canFileTransfer && remotePath && (
                <button
                  type="button"
                  className="btn btn-secondary btn-icon"
                  onClick={() => void refreshRemote(parentPath(remotePath))}
                  aria-label={isFa ? "پوشه بالاتر" : "Remote parent folder"}
                  title={isFa ? "پوشه بالاتر" : "Up one folder"}
                >
                  <UpChevron size={15} />
                </button>
              )}
              <button
                type="button"
                className="btn btn-secondary btn-icon"
                disabled={!canFileTransfer || loadingRemote}
                onClick={() => void refreshRemote(remotePath)}
                aria-label={isFa ? "به‌روزرسانی مقصد" : "Refresh remote folder"}
                title={isFa ? "به‌روزرسانی" : "Refresh"}
              >
                <RefreshCw size={14} />
              </button>
            </div>
          </div>

          {/* Remote Drives Bar or Restricted Host Notice */}
          {canFileTransfer && remoteFullDriveAccess && (
            <div className="kc-drive-bar" role="group" aria-label={isFa ? "درایوهای دستگاه مقصد" : "Remote drives"}>
              <button
                type="button"
                className={`kc-drive-chip${!isDrivePath(remotePath) ? " is-active" : ""}`}
                aria-pressed={!isDrivePath(remotePath)}
                onClick={() => void refreshRemote("")}
              >
                <Folder size={12} aria-hidden="true" />
                <span>{sharedFolderLabel}</span>
              </button>
              <button
                type="button"
                className={`kc-drive-chip${remotePath === DRIVES_ROOT ? " is-active" : ""}`}
                aria-pressed={remotePath === DRIVES_ROOT}
                onClick={() => void refreshRemote(DRIVES_ROOT)}
              >
                <HardDrive size={12} aria-hidden="true" />
                <span>{drivesLabel}</span>
              </button>
              {remoteDrives.map((drive) => {
                const active = driveMatchesPath(drive.name, remotePath);
                return (
                  <button
                    key={drive.name}
                    type="button"
                    className={`kc-drive-chip${active ? " is-active" : ""}`}
                    aria-pressed={active}
                    onClick={() => void refreshRemote(drive.name)}
                  >
                    <HardDrive size={12} aria-hidden="true" />
                    <span className="mono" dir="ltr" style={{ unicodeBidi: "isolate" }}>
                      {drive.name}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {canFileTransfer && !remoteFullDriveAccess && (
            <div className="kc-drive-notice" role="status">
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span className="status-pill status-orange" style={{ minHeight: 22, fontSize: 11 }}>
                  <Lock size={11} aria-hidden="true" />
                  <span>{isFa ? "درایوها قفل است" : "Shared Folder Only"}</span>
                </span>
              </div>
              <span>
                {isFa
                  ? "دسترسی فایل فقط به پوشه اشتراکی میزبان محدود است. میزبان می‌تواند از بخش «مجوزها» در نوار بالای نشست یا «تنظیمات ← دسترسی کامل درایوها»، امکان مرور درایوها را فعال کند."
                  : "File access is restricted to the host's Shared Folder. The host can enable full drive browsing from Permissions in the session bar or Settings -> Default Full Drive Access."}
              </span>
            </div>
          )}

          {/* Remote Breadcrumb Bar */}
          {canFileTransfer && remotePath && (
            <div
              className="kc-breadcrumb-bar"
              dir={isDrivePath(remotePath) ? "ltr" : dir}
              aria-label={isFa ? "مسیر فعلی مقصد" : "Remote breadcrumb"}
            >
              {isDrivePath(remotePath) ? (
                remotePath !== DRIVES_ROOT && (
                  <button
                    type="button"
                    className="kc-breadcrumb-btn"
                    onClick={() => void refreshRemote(DRIVES_ROOT)}
                  >
                    <HardDrive size={11} aria-hidden="true" />
                    <span>{drivesLabel}</span>
                  </button>
                )
              ) : (
                <button
                  type="button"
                  className="kc-breadcrumb-btn"
                  onClick={() => void refreshRemote("")}
                >
                  <Folder size={11} aria-hidden="true" />
                  <span>{sharedFolderLabel}</span>
                </button>
              )}
              {remoteBreadcrumbs.map((crumb, idx) => {
                const isLast = idx === remoteBreadcrumbs.length - 1;
                const showLeadingSep = isDrivePath(remotePath) ? remotePath !== DRIVES_ROOT : true;
                return (
                  <span
                    key={crumb.path}
                    style={{ display: "inline-flex", alignItems: "center", gap: 3, minWidth: 0, maxWidth: "100%" }}
                  >
                    {(idx > 0 || showLeadingSep) && (
                      isDrivePath(remotePath) ? (
                        <ChevronRight size={11} style={{ color: "var(--label-3)", flexShrink: 0 }} aria-hidden="true" />
                      ) : (
                        <CrumbChevron size={11} style={{ color: "var(--label-3)", flexShrink: 0 }} aria-hidden="true" />
                      )
                    )}
                    <button
                      type="button"
                      className={`kc-breadcrumb-btn${isLast ? " is-current" : ""}`}
                      onClick={() => void refreshRemote(crumb.path)}
                    >
                      <span className={isDrivePath(remotePath) ? "mono" : undefined}>{crumb.label}</span>
                    </button>
                  </span>
                );
              })}
            </div>
          )}

          {remoteError && (
            <div className="secondary-text" style={{ color: "var(--status-red-fg)", marginBottom: 6 }}>
              {remoteError}
            </div>
          )}

          <div
            className="matte-cell"
            style={{
              maxHeight: compact ? 160 : 240,
              overflowY: "auto",
              opacity: loadingRemote && remoteEntries.length > 0 ? 0.72 : 1,
              transition: "opacity 120ms ease",
            }}
          >
            {!canFileTransfer ? (
              <div className="secondary-text" style={{ padding: 16, textAlign: "center" }}>
                {isSessionActive
                  ? isFa
                    ? "دستگاه مقصد مجوز انتقال فایل را فعال نکرده است."
                    : "Remote peer did not grant Channel 5 file transfer permission."
                  : isFa
                  ? "مرورگر فایل مقصد هنگام برقراری نشست فعال به‌صورت خودکار فعال می‌شود."
                  : "Remote file browser activates automatically during an active session."}
              </div>
            ) : remoteEntries.length === 0 ? (
              <div className="secondary-text" style={{ padding: 16, textAlign: "center" }}>
                {loadingRemote
                  ? isFa
                    ? "در حال دریافت فهرست پوشه…"
                    : "Loading remote folder…"
                  : isFa
                  ? "پوشه انتخابی دستگاه مقصد خالی است."
                  : "Selected remote folder is empty."}
              </div>
            ) : (
              remoteEntries.map((entry, idx) => (
                <div
                  key={entry.name}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "7px 10px",
                    borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                  }}
                >
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{
                      flex: 1,
                      justifyContent: "flex-start",
                      padding: "2px 6px",
                      minHeight: 28,
                      overflow: "hidden",
                    }}
                    disabled={!entry.is_dir}
                    onClick={() => void refreshRemote(joinPath(remotePath, entry.name))}
                  >
                    {entry.is_dir ? (
                      remotePath === DRIVES_ROOT ? (
                        <HardDrive size={14} style={{ color: "var(--accent-text)", flexShrink: 0 }} />
                      ) : (
                        <Folder size={14} style={{ color: "var(--accent)", flexShrink: 0 }} />
                      )
                    ) : (
                      <File size={14} style={{ color: "var(--label-2)", flexShrink: 0 }} />
                    )}
                    <span
                      dir={isDrivePath(remotePath) ? "ltr" : undefined}
                      className={remotePath === DRIVES_ROOT ? "mono" : undefined}
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        unicodeBidi: "isolate",
                      }}
                    >
                      {entry.name}
                    </span>
                  </button>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                    {!entry.is_dir && (
                      <span className="secondary-text mono" style={{ fontSize: 11 }}>
                        {formatBytes(entry.size)}
                      </span>
                    )}
                    {!entry.is_dir && canTransferHere && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ minHeight: 28, fontSize: 12, padding: "0 10px" }}
                        onClick={() => void handleDownload(entry)}
                        title={isFa ? `دریافت ${entry.name}` : `Download ${entry.name}`}
                      >
                        <ArrowDown size={13} />
                        <span>{isFa ? "دریافت" : "Get"}</span>
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Transfer Queue */}
      <section className="matte-card" style={{ padding: 14, minWidth: 0, maxWidth: "100%", overflow: "hidden" }} aria-label={isFa ? "صف انتقال فایل" : "Transfer Progress"}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <FolderSync size={16} style={{ color: "var(--accent)" }} aria-hidden="true" />
            <span style={{ fontWeight: 600 }}>
              {isFa ? "صف انتقال فایل‌ها" : "Channel 5 Transfer Queue"}
            </span>
          </div>
          <span className="secondary-text">
            {isFa ? "راستی‌آزمایی یکپارچگی و ادامه انتقال ناتمام" : "BLAKE3 chunked + .part resume"}
          </span>
        </div>

        {transfers.length === 0 ? (
          <div className="secondary-text" style={{ padding: "10px 0" }}>
            {isFa
              ? "هیچ انتقال فایل فعال یا اخیری در این نشست وجود ندارد."
              : "No active or recent file transfers in this session."}
          </div>
        ) : (
          <div className="matte-cell" style={{ overflow: "hidden" }}>
            {transfers.map((item, idx) => {
              const pct =
                item.total_bytes > 0
                  ? Math.min(100, Math.round((item.transferred_bytes / item.total_bytes) * 100))
                  : item.status === "verified"
                  ? 100
                  : 0;
              const isActive = item.status === "offered" || item.status === "transferring";
              return (
                <div
                  key={item.transfer_id}
                  style={{
                    padding: "10px 12px",
                    borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                      <span style={{ fontWeight: 600 }}>{item.file_name}</span>
                      <span className="status-pill status-gray">
                        {item.direction === "upload" ? <ArrowUp size={11} /> : <ArrowDown size={11} />}
                        <span>{isFa ? (item.direction === "upload" ? "ارسال" : "دریافت") : item.direction}</span>
                      </span>
                      {item.blake3_verified && item.status === "verified" ? (
                        <span className="status-pill status-green">
                          <ShieldCheck size={12} aria-hidden="true" />
                          <span>{isFa ? "تاییدشده" : "BLAKE3 Verified"}</span>
                        </span>
                      ) : item.status === "failed" || item.status === "cancelled" ? (
                        <span className="status-pill status-red">
                          <XCircle size={12} aria-hidden="true" />
                          <span>
                            {item.status === "cancelled"
                              ? isFa ? "لغو شد" : "Cancelled"
                              : isFa ? "ناموفق" : "Failed"}
                          </span>
                        </span>
                      ) : (
                        <span className="status-pill status-blue">
                          <FolderSync size={12} aria-hidden="true" />
                          <span className="ltr-num">{pct}%</span>
                        </span>
                      )}
                    </div>

                    <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      <span className="secondary-text mono" style={{ fontSize: 11 }}>
                        {formatBytes(item.transferred_bytes)} / {formatBytes(item.total_bytes)}
                      </span>
                      {isActive && (
                        <button
                          type="button"
                          className="btn btn-destructive"
                          style={{ minHeight: 28, fontSize: 12, padding: "0 10px" }}
                          onClick={() => void featuresApi.cancelFileTransfer(item.transfer_id)}
                        >
                          {isFa ? "لغو" : "Cancel"}
                        </button>
                      )}
                    </div>
                  </div>

                  <div
                    style={{
                      height: 5,
                      borderRadius: 9999,
                      background: "var(--fill-2)",
                      overflow: "hidden",
                    }}
                    role="progressbar"
                    aria-valuenow={pct}
                    aria-valuemin={0}
                    aria-valuemax={100}
                  >
                    <div
                      style={{
                        width: `${pct}%`,
                        height: "100%",
                        background:
                          item.status === "failed" || item.status === "cancelled"
                            ? "var(--red-fill)"
                            : item.blake3_verified
                            ? "var(--green)"
                            : "var(--accent-fill)",
                      }}
                    />
                  </div>

                  {item.error && (
                    <div className="secondary-text" style={{ color: "var(--status-red-fg)", fontSize: 11 }}>
                      {item.error}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
