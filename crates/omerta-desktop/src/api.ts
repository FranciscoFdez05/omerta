import { invoke } from "@tauri-apps/api/core";

export type Action = "encrypt" | "decrypt" | "verify";
export type Mode = "sym" | "asym";
export type Format = "omerta" | "zip" | "7z" | "gpg" | "age";

/** Mirrors `JobSpec` in src-tauri/src/jobs.rs. */
export interface JobSpec {
  action: Action;
  paths: string[];
  outputDir: string | null;
  mode: Mode;
  format: Format;
  algorithm: string;
  kdf: string;
  password: string | null;
  keyfiles: string[];
  recipients: string[];
  signKey: string | null;
  signPassword: string | null;
  identity: string | null;
  identityPassword: string | null;
  signer: string | null;
  folderMode: "container" | "perFile";
  compressionLevel: number | null;
  shred: boolean;
  force: boolean;
  threads: number;
}

export interface UiError {
  kind: string;
  message: string;
}

export interface ProgressEvent {
  jobId: number;
  processed: number;
  total: number;
  current: string;
  itemsDone: number;
  itemsTotal: number;
}

export interface ItemResult {
  input: string;
  output: string | null;
  ok: boolean;
  errorKind: string | null;
  error: string | null;
  signer: string | null;
  warnings: string[];
}

export interface FinishedEvent {
  jobId: number;
  status: "ok" | "partial" | "failed" | "cancelled";
  items: ItemResult[];
  error: UiError | null;
}

export interface KeyEntry {
  name: string;
  fingerprint: string;
  postQuantum: boolean;
  hasPrivate: boolean;
  publicPath: string;
}

export interface InspectInfo {
  path: string;
  size: number;
  payload: string;
  algorithm: string;
  compression: string;
  chunkSize: number;
  signer: string | null;
  slots: string[];
  needsIdentity: boolean;
  needsPassword: boolean;
}

export interface ShellRequest {
  action: Action | null;
  paths: string[];
}

export interface UpdateInfo {
  current: string;
  latest: string;
  available: boolean;
}

export interface UpdateProgress {
  processed: number;
  /** 0 if unknown. */
  total: number;
}

export const api = {
  startJob: (spec: JobSpec) => invoke<number>("start_job", { spec }),
  cancelJob: (jobId: number) => invoke<void>("cancel_job", { jobId }),
  inspectFile: (path: string) => invoke<InspectInfo>("inspect_file", { path }),
  defaultThreads: () => invoke<number>("default_threads"),
  shredWarning: () => invoke<string>("shred_warning"),
  licenses: () => invoke<string>("licenses"),
  listKeys: () => invoke<KeyEntry[]>("list_keys"),
  generateKey: (name: string, password: string, postQuantum: boolean) =>
    invoke<KeyEntry>("generate_key", { name, password, postQuantum }),
  importKey: (path: string, name: string, password: string | null) =>
    invoke<KeyEntry>("import_key", { path, name, password }),
  exportPublicKey: (name: string, destination: string) =>
    invoke<void>("export_public_key", { name, destination }),
  deleteKey: (name: string) => invoke<void>("delete_key", { name }),
  keyDirectory: () => invoke<string>("key_directory"),
  initialRequest: () => invoke<ShellRequest>("initial_request"),
  shellIntegrationStatus: () => invoke<boolean | null>("shell_integration_status"),
  setShellIntegration: (enabled: boolean, label: string) =>
    invoke<void>("set_shell_integration", { enabled, label }),
  checkUpdate: () => invoke<UpdateInfo>("check_update"),
  /** On success the app closes and the new version opens. */
  installUpdate: () => invoke<void>("install_update"),
};

export function asUiError(error: unknown): UiError {
  if (error && typeof error === "object" && "kind" in error && "message" in error) {
    return error as UiError;
  }
  return { kind: "other", message: String(error) };
}
