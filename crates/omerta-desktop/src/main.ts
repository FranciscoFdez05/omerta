import "./styles.css";

import { getVersion } from "@tauri-apps/api/app";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { ask, open, save } from "@tauri-apps/plugin-dialog";

import {
  api,
  asUiError,
  type Action,
  type FinishedEvent,
  type Format,
  type JobSpec,
  type KeyEntry,
  type Mode,
  type ProgressEvent,
  type ShellRequest,
  type UpdateInfo,
  type UpdateProgress,
} from "./api";
import { enhanceSelects } from "./dropdown";
import { errorText, getLanguage, setLanguage, t, translateDocument, type Language } from "./i18n";

// ------------------------------------------------------------------ state

interface Job {
  id: number;
  action: Action;
  count: number;
  status: "running" | "ok" | "partial" | "failed" | "cancelled";
  processed: number;
  total: number;
  itemsDone: number;
  itemsTotal: number;
  current: string;
  element: HTMLElement;
  finished?: FinishedEvent;
}

const state = {
  action: "encrypt" as Action,
  mode: "sym" as Mode,
  selection: [] as string[],
  keyfiles: [] as string[],
  outputDir: null as string | null,
  keys: [] as KeyEntry[],
  jobs: new Map<number, Job>(),
  algorithms: {} as Partial<Record<Format, string>>,
  update: null as UpdateInfo | null,
};

// --------------------------------------------------------------- helpers

function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing element #${id}`);
  return element as T;
}

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function baseName(path: string): string {
  const parts = path.split(/[\\/]/).filter((p) => p.length > 0);
  return parts[parts.length - 1] ?? path;
}

function humanBytes(bytes: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${bytes} B` : `${value.toFixed(1)} ${units[unit]}`;
}

let toastTimer: number | undefined;
function toast(message: string, isError = false): void {
  const box = byId("toast");
  box.textContent = message;
  box.classList.toggle("error", isError);
  box.classList.remove("hidden");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => box.classList.add("hidden"), 4500);
}

function showError(error: unknown): void {
  const uiError = asUiError(error);
  const detail = uiError.kind === "usage" || uiError.kind === "other" ? ` ${uiError.message}` : "";
  toast(`${errorText(uiError.kind)}${detail}`, true);
}

// ------------------------------------------------------------- theming

type Theme = "system" | "light" | "dark";

function applyTheme(theme: Theme): void {
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const dark = theme === "dark" || (theme === "system" && prefersDark);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

function currentTheme(): Theme {
  return (localStorage.getItem("theme") as Theme | null) ?? "system";
}

function setTheme(theme: Theme): void {
  localStorage.setItem("theme", theme);
  byId<HTMLSelectElement>("theme").value = theme;
  applyTheme(theme);
}

// ---------------------------------------------------------------- tabs

function setupTabs(): void {
  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      byId(`tab-${tab.dataset.tab}`).classList.add("active");
    });
  });
}

// ------------------------------------------------------ action and mode

function setAction(action: Action): void {
  state.action = action;
  document.querySelectorAll<HTMLButtonElement>("#actionSelector button").forEach((b) => {
    b.classList.toggle("active", b.dataset.action === action);
  });
  document.body.dataset.action = action;
  byId("start").textContent = t(
    action === "encrypt" ? "actionEncrypt" : action === "decrypt" ? "actionDecrypt" : "actionVerify",
  );
  applyFormat();
}

function setMode(mode: Mode): void {
  state.mode = mode;
  document.querySelectorAll<HTMLButtonElement>("#modeSelector button").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === mode);
  });
  document.body.dataset.mode = mode;
}

/** Algorithms of each format, the default first. The names are those of omerta-core. */
const ALGORITHMS: Record<Format, [value: string, label: string][]> = {
  omerta: [
    ["xchacha20-poly1305", "XChaCha20-Poly1305"],
    ["aes-256-gcm", "AES-256-GCM"],
    ["aes-256-gcm-siv", "AES-256-GCM-SIV"],
    ["chacha20-poly1305", "ChaCha20-Poly1305"],
    ["serpent-256-eax", "Serpent-256-EAX"],
    ["cascade", "AES-256-GCM + XChaCha20-Poly1305"],
    ["triple-cascade", "AES-256 + Serpent-256 + XChaCha20"],
  ],
  zip: [
    ["aes-256", "AES-256"],
    ["aes-192", "AES-192"],
    ["aes-128", "AES-128"],
  ],
  "7z": [["aes-256", "AES-256"]],
  gpg: [
    ["aes-256", "AES-256"],
    ["aes-192", "AES-192"],
    ["aes-128", "AES-128"],
    ["camellia-256", "Camellia-256"],
    ["twofish-256", "Twofish-256"],
  ],
  age: [["chacha20-poly1305", "ChaCha20-Poly1305"]],
};

const FORMAT_HINTS = {
  omerta: null,
  zip: "formatZipHint",
  "7z": "format7zHint",
  gpg: "formatGpgHint",
  age: "formatAgeHint",
} as const;

/** Offer the algorithms of the format, keeping the last one chosen for it. */
function renderAlgorithms(format: Format): void {
  const select = byId<HTMLSelectElement>("algorithm");
  if (select.dataset.format === format) return;
  select.dataset.format = format;
  select.replaceChildren(
    ...ALGORITHMS[format].map(([value, label]) => {
      const option = element("option", undefined, label);
      option.value = value;
      return option;
    }),
  );
  select.value = state.algorithms[format] ?? ALGORITHMS[format][0][0];
  select.disabled = ALGORITHMS[format].length === 1;
}

/** Formats of other programs only support a password. */
function applyFormat(): void {
  const format = selectedFormat();
  document.body.dataset.format = format;
  if (state.action === "encrypt" && format !== "omerta") setMode("sym");
  renderAlgorithms(format);
  const hint = byId("formatHint");
  const hintKey = FORMAT_HINTS[format];
  hint.classList.toggle("hidden", hintKey === null);
  hint.textContent = hintKey ? t(hintKey) : "";
}

function selectedFormat(): Format {
  return byId<HTMLSelectElement>("format").value as Format;
}

const isEncryptedName = (path: string): boolean => /\.(omerta|age|gpg|pgp)$/i.test(path);

// ------------------------------------------------------------ selection

function addPaths(paths: string[]): void {
  for (const path of paths) {
    if (!state.selection.includes(path)) state.selection.push(path);
  }
  renderSelection();
  void suggestModeFromSelection();
}

/** When decrypting, peek at the first header to pick the right mode. */
async function suggestModeFromSelection(): Promise<void> {
  if (state.action === "encrypt") return;
  const first = state.selection.find((p) => p.toLowerCase().endsWith(".omerta"));
  if (!first) {
    if (state.selection.some((p) => /\.(age|zip|7z|gpg|pgp|asc)$/i.test(p))) setMode("sym");
    return;
  }
  try {
    const info = await api.inspectFile(first);
    if (info.needsIdentity && !info.needsPassword) setMode("asym");
    if (info.needsPassword && !info.needsIdentity) setMode("sym");
  } catch {
    // Not readable yet; the job will report it.
  }
}

function renderSelection(): void {
  const list = byId("selectionList");
  list.replaceChildren();
  for (const path of state.selection) {
    const row = element("li");
    const name = element("span", "name", baseName(path));
    name.title = path;
    const remove = element("button", "link", "✕");
    remove.addEventListener("click", () => {
      state.selection = state.selection.filter((p) => p !== path);
      renderSelection();
    });
    row.append(name, remove);
    list.append(row);
  }
  byId("selectionEmpty").classList.toggle("hidden", state.selection.length > 0);
  byId("statusSelection").textContent = `${t("selection")}: ${state.selection.length}`;
}

function renderKeyfiles(): void {
  const list = byId("keyfileList");
  list.replaceChildren();
  for (const path of state.keyfiles) {
    const chip = element("span", "chip", baseName(path));
    chip.title = path;
    const remove = element("button", "link", "✕");
    remove.addEventListener("click", () => {
      state.keyfiles = state.keyfiles.filter((p) => p !== path);
      renderKeyfiles();
    });
    chip.append(remove);
    list.append(chip);
  }
}

function setupSelection(): void {
  byId("format").addEventListener("change", applyFormat);
  byId("algorithm").addEventListener("change", () => {
    state.algorithms[selectedFormat()] = byId<HTMLSelectElement>("algorithm").value;
  });
  byId("addFiles").addEventListener("click", async () => {
    const picked = await open({ multiple: true, directory: false });
    if (picked) addPaths(Array.isArray(picked) ? picked : [picked]);
  });
  byId("addFolder").addEventListener("click", async () => {
    const picked = await open({ multiple: true, directory: true });
    if (picked) addPaths(Array.isArray(picked) ? picked : [picked]);
  });
  byId("clearSelection").addEventListener("click", () => {
    state.selection = [];
    renderSelection();
  });
  byId("addKeyfile").addEventListener("click", async () => {
    const picked = await open({ multiple: true, directory: false });
    if (!picked) return;
    for (const path of Array.isArray(picked) ? picked : [picked]) {
      if (!state.keyfiles.includes(path)) state.keyfiles.push(path);
    }
    renderKeyfiles();
  });
  byId("chooseOutput").addEventListener("click", async () => {
    const picked = await open({ directory: true, multiple: false });
    if (typeof picked === "string") {
      state.outputDir = picked;
      byId<HTMLInputElement>("outputDir").value = picked;
    }
  });
  byId("clearOutput").addEventListener("click", () => {
    state.outputDir = null;
    byId<HTMLInputElement>("outputDir").value = "";
  });

  const dropZone = byId("dropZone");
  void getCurrentWebview().onDragDropEvent((event) => {
    const payload = event.payload;
    if (payload.type === "enter" || payload.type === "over") {
      dropZone.classList.add("dragging");
    } else if (payload.type === "leave") {
      dropZone.classList.remove("dragging");
    } else if (payload.type === "drop") {
      dropZone.classList.remove("dragging");
      addPaths(payload.paths);
      if (payload.paths.every(isEncryptedName) && state.action === "encrypt") {
        setAction("decrypt");
        void suggestModeFromSelection();
      }
    }
  });
}

// ------------------------------------------------------- password meter

function passwordStrength(password: string): number {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;
  const bits = password.length * Math.log2(Math.max(pool, 2));
  return Math.min(1, bits / 100);
}

function setupPasswordMeter(): void {
  const input = byId<HTMLInputElement>("password");
  const bar = byId("strengthBar");
  input.addEventListener("input", () => {
    const strength = passwordStrength(input.value);
    bar.style.width = `${Math.round(strength * 100)}%`;
    bar.dataset.level = strength < 0.35 ? "weak" : strength < 0.7 ? "fair" : "strong";
  });
}

// ------------------------------------------------------------------ keys

function fillKeySelect(select: HTMLSelectElement, keys: KeyEntry[], emptyLabel: string | null): void {
  const previous = select.value;
  select.replaceChildren();
  if (emptyLabel !== null) {
    const option = element("option", undefined, emptyLabel);
    option.value = "";
    select.append(option);
  }
  for (const key of keys) {
    const option = element("option", undefined, `${key.name} (${key.fingerprint.slice(0, 9)})`);
    option.value = key.name;
    select.append(option);
  }
  if ([...select.options].some((o) => o.value === previous)) select.value = previous;
}

function renderKeyPickers(): void {
  const own = state.keys.filter((k) => k.hasPrivate);
  fillKeySelect(byId<HTMLSelectElement>("identity"), own, null);
  byId("identityHint").classList.toggle("hidden", own.length > 0);
  byId("signHint").classList.toggle("hidden", own.length > 0);
  fillKeySelect(byId<HTMLSelectElement>("signKey"), own, t("signNone"));
  fillKeySelect(byId<HTMLSelectElement>("signer"), state.keys, t("signerAny"));
  updateSignPasswordVisibility();

  const recipients = byId("recipientList");
  const checked = new Set(
    [...recipients.querySelectorAll<HTMLInputElement>("input:checked")].map((i) => i.value),
  );
  recipients.replaceChildren();
  if (state.keys.length === 0) {
    recipients.append(element("p", "muted small", t("noKeys")));
  }
  for (const key of state.keys) {
    const label = element("label", "check");
    const box = element("input");
    box.type = "checkbox";
    box.value = key.name;
    box.checked = checked.has(key.name);
    const text = element("span", undefined, `${key.name}${key.postQuantum ? " (PQ)" : ""}`);
    label.title = key.fingerprint;
    label.append(box, text);
    recipients.append(label);
  }
}

function renderKeyTable(): void {
  const rows = byId("keyRows");
  rows.replaceChildren();
  for (const key of state.keys) {
    const row = element("tr");
    row.append(element("td", undefined, key.name));
    const fingerprint = element("td");
    fingerprint.append(element("code", undefined, key.fingerprint));
    row.append(fingerprint);
    const kind = `${key.hasPrivate ? t("keyOwn") : t("keyPublic")}${key.postQuantum ? " + PQ" : ""}`;
    row.append(element("td", undefined, kind));
    const actions = element("td", "actions");
    const exportButton = element("button", "link", t("exportPublic"));
    exportButton.addEventListener("click", async () => {
      const destination = await save({ defaultPath: `${key.name}.omerta-pub` });
      if (!destination) return;
      try {
        await api.exportPublicKey(key.name, destination);
        toast(t("keyExported"));
      } catch (error) {
        showError(error);
      }
    });
    const deleteButton = element("button", "link danger", t("delete"));
    deleteButton.addEventListener("click", async () => {
      const confirmed = await ask(t("confirmDelete", { name: key.name }), { kind: "warning" });
      if (!confirmed) return;
      try {
        await api.deleteKey(key.name);
        await refreshKeys();
      } catch (error) {
        showError(error);
      }
    });
    actions.append(exportButton, deleteButton);
    row.append(actions);
    rows.append(row);
  }
  byId("keysEmpty").classList.toggle("hidden", state.keys.length > 0);
}

async function refreshKeys(): Promise<void> {
  try {
    state.keys = await api.listKeys();
  } catch (error) {
    showError(error);
    state.keys = [];
  }
  renderKeyPickers();
  renderKeyTable();
}

function updateSignPasswordVisibility(): void {
  const signing = byId<HTMLSelectElement>("signKey").value !== "";
  byId("signPasswordField").classList.toggle("hidden", !signing);
}

function setupKeys(): void {
  byId("signKey").addEventListener("change", updateSignPasswordVisibility);

  byId("generateKey").addEventListener("click", async () => {
    const name = byId<HTMLInputElement>("newKeyName").value.trim();
    const password = byId<HTMLInputElement>("newKeyPassword");
    const confirmation = byId<HTMLInputElement>("newKeyPasswordConfirm");
    if (!name) return toast(t("errKeyName"), true);
    if (!password.value) return toast(t("errPasswordEmpty"), true);
    if (password.value !== confirmation.value) return toast(t("errPasswordsMismatch"), true);
    const button = byId<HTMLButtonElement>("generateKey");
    button.disabled = true;
    try {
      await api.generateKey(name, password.value, byId<HTMLInputElement>("newKeyPq").checked);
      password.value = "";
      confirmation.value = "";
      byId<HTMLInputElement>("newKeyName").value = "";
      toast(t("keyGenerated", { name }));
      await refreshKeys();
    } catch (error) {
      showError(error);
    } finally {
      button.disabled = false;
    }
  });

  document.querySelectorAll<HTMLButtonElement>(".go-to-keys").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelector<HTMLButtonElement>('.tab[data-tab="keys"]')?.click();
    });
  });

  byId("importKey").addEventListener("click", async () => {
    const picked = await open({
      multiple: false,
      directory: false,
      filters: [{ name: "Omertà key", extensions: ["omerta-pub", "omerta-key"] }],
    });
    if (typeof picked !== "string") return;
    let name = byId<HTMLInputElement>("importKeyName").value.trim();
    if (!name) name = baseName(picked).replace(/\.omerta-(pub|key)$/i, "");
    const passwordInput = byId<HTMLInputElement>("importKeyPassword");
    const isPrivate = /\.omerta-key$/i.test(picked);
    if (isPrivate && !passwordInput.value) {
      toast(t("errImportPassword"), true);
      passwordInput.focus();
      return;
    }
    try {
      await api.importKey(picked, name, isPrivate ? passwordInput.value : null);
      passwordInput.value = "";
      byId<HTMLInputElement>("importKeyName").value = "";
      toast(t("keyImported", { name }));
      await refreshKeys();
    } catch (error) {
      showError(error);
    }
  });
}

// ------------------------------------------------------------------ jobs

function jobTitle(job: Job): string {
  const verb = job.action === "encrypt" ? t("jobEncrypt") : job.action === "decrypt" ? t("jobDecrypt") : t("jobVerify");
  return `${verb}: ${job.count} ${t("items")}`;
}

function statusLabel(status: Job["status"]): string {
  switch (status) {
    case "running":
      return t("statusRunning");
    case "ok":
      return t("statusOk");
    case "partial":
      return t("statusPartial");
    case "failed":
      return t("statusFailed");
    case "cancelled":
      return t("statusCancelled");
  }
}

function renderJob(job: Job): void {
  const root = job.element;
  root.replaceChildren();
  root.className = `job job-${job.status}`;

  const header = element("div", "job-header");
  header.append(element("strong", undefined, jobTitle(job)));
  header.append(element("span", "badge", statusLabel(job.status)));
  if (job.status === "running") {
    const cancel = element("button", "link danger", t("cancel"));
    cancel.addEventListener("click", () => void api.cancelJob(job.id));
    header.append(cancel);
  }
  root.append(header);

  if (job.status === "running") {
    const fraction = job.total > 0 ? job.processed / job.total : 0;
    const bar = element("div", "progress");
    const fill = element("div", "progress-fill");
    fill.style.width = `${Math.round(Math.min(1, fraction) * 100)}%`;
    if (job.processed === 0 && job.itemsDone === 0) fill.classList.add("indeterminate");
    bar.append(fill);
    root.append(bar);
    const detail =
      job.processed === 0 && job.itemsDone === 0
        ? t("derivingKey")
        : `${humanBytes(job.processed)} / ${humanBytes(job.total)} - ${t("itemsProgress", {
            done: job.itemsDone,
            total: job.itemsTotal,
          })} ${job.current ? `- ${baseName(job.current)}` : ""}`;
    root.append(element("p", "muted small", detail));
  }

  if (job.finished) {
    if (job.finished.error) {
      const message = job.finished.error;
      root.append(element("p", "error-text", `${errorText(message.kind)} ${message.message}`));
    }
    const list = element("ul", "results");
    for (const item of job.finished.items) {
      const row = element("li", item.ok ? "ok" : "failed");
      const name = element("span", "name", baseName(item.input));
      name.title = item.input;
      row.append(name);
      if (item.ok) {
        const text =
          job.action === "verify" ? t("verified") : `-> ${item.output ? baseName(item.output) : ""}`;
        const target = element("span", "muted", text);
        if (item.output) target.title = item.output;
        row.append(target);
        if (item.signer) {
          row.append(element("span", "muted small", `${t("signedBy")} ${item.signer.slice(0, 16)}...`));
        }
        for (const warning of item.warnings) row.append(element("span", "warning-text small", warning));
      } else {
        const text = element("span", "error-text", errorText(item.errorKind));
        text.title = item.error ?? "";
        row.append(text);
      }
      list.append(row);
    }
    root.append(list);
  }
}

function renderJobsEmpty(): void {
  byId("jobEmpty").classList.toggle("hidden", state.jobs.size > 0);
}

function collectSpec(): JobSpec | null {
  if (state.selection.length === 0) {
    toast(t("errNoSelection"), true);
    return null;
  }
  const value = (id: string) => byId<HTMLInputElement | HTMLSelectElement>(id).value;
  const checked = (id: string) => byId<HTMLInputElement>(id).checked;
  const password = value("password");
  const format = state.action === "encrypt" ? selectedFormat() : "omerta";
  const keyfiles = format === "omerta" ? state.keyfiles : [];
  const spec: JobSpec = {
    action: state.action,
    paths: [...state.selection],
    outputDir: state.action === "verify" ? null : state.outputDir,
    mode: state.mode,
    format,
    algorithm: value("algorithm"),
    kdf: value("kdf"),
    password: null,
    keyfiles: [],
    recipients: [],
    signKey: null,
    signPassword: null,
    identity: null,
    identityPassword: null,
    signer: null,
    folderMode: format === "age" || format === "gpg" || value("folderMode") === "perFile" ? "perFile" : "container",
    compressionLevel: format === "age" ? null : Number(value("compression")) || null,
    shred: state.action === "encrypt" && checked("shred"),
    force: checked("force"),
    threads: Number(value("threads")) || 0,
  };

  if (state.mode === "sym") {
    if (state.action === "encrypt") {
      if (!password && keyfiles.length === 0) {
        toast(t("errPasswordEmpty"), true);
        return null;
      }
      if (password !== value("passwordConfirm")) {
        toast(t("errPasswordsMismatch"), true);
        return null;
      }
    }
    spec.password = password;
    spec.keyfiles = [...keyfiles];
  } else if (state.action === "encrypt") {
    spec.recipients = [...byId("recipientList").querySelectorAll<HTMLInputElement>("input:checked")].map(
      (i) => i.value,
    );
    if (spec.recipients.length === 0) {
      toast(t("errNoRecipients"), true);
      return null;
    }
  } else {
    spec.identity = value("identity") || null;
    if (!spec.identity) {
      toast(t("errNoIdentity"), true);
      return null;
    }
    spec.identityPassword = value("identityPassword");
  }

  if (state.action === "encrypt") {
    const signKey = value("signKey");
    if (signKey && format === "omerta") {
      spec.signKey = signKey;
      spec.signPassword = value("signPassword");
    }
  } else {
    spec.signer = value("signer") || null;
  }
  return spec;
}

function clearSecrets(): void {
  for (const id of ["password", "passwordConfirm", "identityPassword", "signPassword"]) {
    byId<HTMLInputElement>(id).value = "";
  }
  byId("strengthBar").style.width = "0%";
}

async function startJob(): Promise<void> {
  const spec = collectSpec();
  if (!spec) return;
  if (spec.shred) {
    const confirmed = await ask(t("confirmShred"), { kind: "warning" });
    if (!confirmed) return;
  }
  try {
    const id = await api.startJob(spec);
    const job: Job = {
      id,
      action: spec.action,
      count: spec.paths.length,
      status: "running",
      processed: 0,
      total: 0,
      itemsDone: 0,
      itemsTotal: 0,
      current: "",
      element: element("div"),
    };
    state.jobs.set(id, job);
    byId("jobList").prepend(job.element);
    renderJob(job);
    renderJobsEmpty();
    clearSecrets();
    state.selection = [];
    renderSelection();
  } catch (error) {
    showError(error);
  }
}

function setupJobs(): void {
  byId("start").addEventListener("click", () => void startJob());
  byId("clearFinished").addEventListener("click", () => {
    for (const [id, job] of state.jobs) {
      if (job.status !== "running") {
        job.element.remove();
        state.jobs.delete(id);
      }
    }
    renderJobsEmpty();
  });

  void listen<ProgressEvent>("job://progress", (event) => {
    const job = state.jobs.get(event.payload.jobId);
    if (!job || job.status !== "running") return;
    Object.assign(job, {
      processed: event.payload.processed,
      total: event.payload.total,
      itemsDone: event.payload.itemsDone,
      itemsTotal: event.payload.itemsTotal,
      current: event.payload.current || job.current,
    });
    renderJob(job);
  });

  void listen<FinishedEvent>("job://finished", (event) => {
    const job = state.jobs.get(event.payload.jobId);
    if (!job) return;
    job.status = event.payload.status;
    job.finished = event.payload;
    renderJob(job);
  });
}

// ------------------------------------------------------- shell requests

function handleShellRequest(request: ShellRequest): void {
  if (request.paths.length === 0) return;
  if (request.action) setAction(request.action);
  document.querySelector<HTMLButtonElement>('.tab[data-tab="work"]')?.click();
  addPaths(request.paths);
}

// -------------------------------------------------------------- updates

function renderUpdate(): void {
  const update = state.update;
  const install = byId("installUpdate");
  install.classList.toggle("hidden", !update?.available);
  if (update) {
    install.textContent = t("updateInstall", { version: update.latest });
    byId("updateStatus").textContent = update.available
      ? t("updateAvailable", { version: update.latest })
      : t("updateNone", { version: update.current });
  } else {
    byId("updateStatus").textContent = "";
  }
}

async function checkUpdate(): Promise<void> {
  const button = byId<HTMLButtonElement>("checkUpdate");
  button.disabled = true;
  byId("updateStatus").textContent = t("updateChecking");
  try {
    state.update = await api.checkUpdate();
  } finally {
    button.disabled = false;
    renderUpdate();
  }
}

async function installUpdate(): Promise<void> {
  if (!state.update) return;
  if ([...state.jobs.values()].some((job) => job.status === "running")) {
    return toast(t("errbusy"), true);
  }
  const confirmed = await ask(t("confirmUpdate", { version: state.update.latest }), { kind: "info" });
  if (!confirmed) return;
  const buttons = [byId<HTMLButtonElement>("checkUpdate"), byId<HTMLButtonElement>("installUpdate")];
  for (const button of buttons) button.disabled = true;
  try {
    await api.installUpdate();
  } catch (error) {
    showError(error);
  } finally {
    for (const button of buttons) button.disabled = false;
    byId("updateProgress").classList.add("hidden");
    renderUpdate();
  }
}

function setupUpdates(): void {
  byId("checkUpdate").addEventListener("click", () => void checkUpdate().catch(showError));
  byId("installUpdate").addEventListener("click", () => void installUpdate());
  void listen<UpdateProgress>("update://progress", ({ payload }) => {
    const bar = byId("updateProgress");
    bar.classList.remove("hidden");
    const fraction = payload.total > 0 ? Math.min(1, payload.processed / payload.total) : 0;
    (bar.firstElementChild as HTMLElement).style.width = `${Math.round(fraction * 100)}%`;
    byId("updateStatus").textContent = t("updateDownloading", { done: humanBytes(payload.processed) });
  });

  // Off by default: the app does not use the network unless asked to.
  const onStart = byId<HTMLInputElement>("updateOnStart");
  onStart.checked = localStorage.getItem("updateOnStart") === "true";
  onStart.addEventListener("change", () => {
    localStorage.setItem("updateOnStart", String(onStart.checked));
  });
  if (onStart.checked) {
    checkUpdate()
      .then(() => {
        if (state.update?.available) {
          toast(`${t("updateAvailable", { version: state.update.latest })} ${t("tabSettings")} > ${t("updateInstall", { version: state.update.latest })}`);
        }
      })
      .catch(() => {
        // Without connection: it was not asked for just now.
      });
  }
}

// ------------------------------------------------------------- settings

async function setupSettings(): Promise<void> {
  const language = byId<HTMLSelectElement>("language");
  language.value = getLanguage();
  language.addEventListener("change", () => {
    localStorage.setItem("language", language.value);
    setLanguage(language.value as Language);
    retranslate();
  });

  const theme = byId<HTMLSelectElement>("theme");
  theme.value = currentTheme();
  theme.addEventListener("change", () => setTheme(theme.value as Theme));
  byId("themeToggle").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme === "dark";
    setTheme(dark ? "light" : "dark");
  });
  window
    .matchMedia("(prefers-color-scheme: dark)")
    .addEventListener("change", () => applyTheme(currentTheme()));

  try {
    const status = await api.shellIntegrationStatus();
    if (status !== null) {
      byId("shellIntegration").classList.remove("hidden");
      const toggle = byId<HTMLInputElement>("shellToggle");
      toggle.checked = status;
      toggle.addEventListener("change", async () => {
        try {
          await api.setShellIntegration(toggle.checked, t("shellLabel"));
        } catch (error) {
          toggle.checked = !toggle.checked;
          showError(error);
        }
      });
    }
  } catch {
    // Not available on this platform.
  }

  try {
    byId("keyFolder").textContent = await api.keyDirectory();
  } catch {
    byId("keyFolder").textContent = "-";
  }

  byId("statusVersion").textContent = await getVersion()
    .then((version) => `Omertà ${version}`)
    .catch(() => "Omertà");

  const licenses = byId<HTMLDialogElement>("licensesDialog");
  byId("showLicenses").addEventListener("click", async () => {
    try {
      byId("licensesText").textContent = await api.licenses();
      licenses.showModal();
    } catch (error) {
      showError(error);
    }
  });
  byId("closeLicenses").addEventListener("click", () => licenses.close());

  const shredWarning = byId("shredWarning");
  shredWarning.textContent = await api.shredWarning().catch(() => "");
  byId<HTMLInputElement>("shred").addEventListener("change", (event) => {
    shredWarning.classList.toggle("hidden", !(event.target as HTMLInputElement).checked);
  });
}

function retranslate(): void {
  translateDocument();
  setAction(state.action);
  renderSelection();
  renderKeyPickers();
  renderKeyTable();
  renderUpdate();
  for (const job of state.jobs.values()) renderJob(job);
}

// ------------------------------------------------------------------ boot

async function boot(): Promise<void> {
  const savedLanguage = localStorage.getItem("language") as Language | null;
  const systemLanguage: Language = navigator.language.toLowerCase().startsWith("es") ? "es" : "en";
  setLanguage(savedLanguage ?? systemLanguage);
  applyTheme(currentTheme());
  translateDocument();
  enhanceSelects();

  setupTabs();
  setupSelection();
  setupPasswordMeter();
  setupKeys();
  setupJobs();
  await setupSettings();
  setupUpdates();

  document.querySelectorAll<HTMLButtonElement>("#actionSelector button").forEach((button) => {
    button.addEventListener("click", () => {
      setAction(button.dataset.action as Action);
      void suggestModeFromSelection();
    });
  });
  document.querySelectorAll<HTMLButtonElement>("#modeSelector button").forEach((button) => {
    button.addEventListener("click", () => setMode(button.dataset.mode as Mode));
  });

  setAction("encrypt");
  setMode("sym");
  renderSelection();
  renderJobsEmpty();
  await refreshKeys();

  void listen<ShellRequest>("shell://open", (event) => handleShellRequest(event.payload));
  try {
    handleShellRequest(await api.initialRequest());
  } catch {
    // Started without arguments.
  }
}

void boot();
