(() => {
  "use strict";

  const KEY_LABELS = {
    A: "A · 标准读写",
    B: "B · 标准只读",
    G: "G · SHA-256 读写",
    H: "H · SHA-256 只读",
    D: "D · 加密读写",
    E: "E · 加密只读",
    F: "F · 零知识密文",
    M: "M · 身份主密钥",
  };

  // Discard the credential left by older dashboards. Keep new keys in this
  // page's memory only; reloads intentionally require authentication again.
  sessionStorage.removeItem("rustle_sync_api_key");
  const state = {
    apiKey: "",
    client: null,
    settings: null,
    folders: [],
    disconnected: [],
    addMode: "create",
    masterMode: "create",
    activeFolderId: null,
    fileRequest: null,
    expandedFileFolders: new Map(),
    activeDetailTab: "keys",
    activeFolderDetail: null,
    activeFiles: [],
    peerRequest: null,
    pollTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function toast(message, isError = false) {
    const box = $("toast-container");
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " error" : "");
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function api(method, path, body = null) {
    const headers = {};
    const apiKey = state.apiKey;
    if (apiKey) headers["X-Api-Key"] = apiKey;
    const opts = { method, headers, credentials: "same-origin" };
    if (body !== null) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      // A late response from an older request must not clear a newer key.
      if (state.apiKey === apiKey) {
        state.apiKey = "";
        $("modal-auth").classList.remove("hidden");
      }
      throw new Error("需要认证");
    }
    const payload = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(payload.error || `HTTP ${resp.status}`);
    }
    return payload.data;
  }

  async function suggestedFolderPath(foldername, existing = false) {
    try {
      const response = await api("POST", "/api/v2/client/suggestedfolderpath", { foldername, existing });
      return typeof response.path === "string" ? response.path : "";
    } catch {
      // A missing or occupied default is not a reason to prevent manual
      // selection of a valid server path. Do not invent a client-side path.
      return "";
    }
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
  }

  function formatTime(ts) {
    if (!ts) return "尚未同步";
    const d = new Date(ts * 1000);
    return d.toLocaleString();
  }

  function formatRate(dl, ul) {
    const f = (v) => (!v || v < 0 ? "不限" : `${v} KiB/s`);
    if ((!dl || dl < 0) && (!ul || ul < 0)) return "不限";
    return `↓ ${f(dl)} / ↑ ${f(ul)}`;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast("已复制到剪贴板");
    } catch {
      toast("复制失败，请手动选中复制", true);
    }
  }

  function makeBadge(text, cls = "subtle") {
    const span = document.createElement("span");
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  function renderHeaderAndStats() {
    const c = state.client || {};
    const s = state.settings || {};
    $("device-name").textContent = s.devicename || "Rustle Sync";
    const versionBadge = $("version-badge");
    versionBadge.textContent = c.version ? `v${c.version}` : "";
    versionBadge.classList.toggle("hidden", !c.version);
    const pid = c.peerid || "";
    $("copy-peer-id").textContent = pid ? `Peer ID: ${pid.slice(0, 12)}…${pid.slice(-6)}` : "Peer ID: —";
    $("copy-peer-id").dataset.fullPeerId = pid;

    const pauseBtn = $("btn-pause");
    pauseBtn.textContent = c.paused ? "恢复全局同步" : "暂停同步";
    pauseBtn.classList.toggle("primary", Boolean(c.paused));
    pauseBtn.classList.toggle("ghost", !c.paused);

    $("stat-folders").textContent = String(state.folders.length);
    $("stat-disconnected").textContent = `已断开 ${state.disconnected.length}`;

    const totalPeers = state.folders.reduce((sum, f) => sum + (f.onlinepeerscount || 0), 0);
    $("stat-peers").textContent = String(totalPeers);
    $("stat-sync-state").textContent = c.paused ? "全局已暂停" : "同步服务运行中";

    $("stat-rates").textContent = formatRate(s.dlrate, s.ulrate);
    $("stat-trash").textContent = s.sync_trash_ttl > 0 ? `归档保留 ${s.sync_trash_ttl} 天` : "归档自动清理已关闭";

    $("stat-port").textContent = s.listeningport ? `:${s.listeningport}` : "—";
    const netBits = [];
    if (s.external_port) {
      netBits.push(`映射 :${s.external_port}${s.nat_protocol ? ` (${s.nat_protocol})` : ""}`);
    }
    if (s.dht_port) {
      netBits.push(`DHT :${s.dht_port} (${s.dht_nodes_count || 0} 节点)`);
    }
    netBits.push(`流压缩: ${s.tunnel_compress_stream ? "开启" : "关闭"}`);
    $("stat-net-extra").textContent = netBits.join(" · ");
  }

  function renderFolderRow(folder, disconnected = false) {
    const row = document.createElement("div");
    row.className = "folder-row";

    const main = document.createElement("div");
    main.className = "folder-main";

    const head = document.createElement("div");
    head.className = "folder-head";

    const nameEl = document.createElement("span");
    nameEl.className = "folder-name";
    nameEl.textContent = folder.name || folder.id;
    head.appendChild(nameEl);

    const typeCls = folder.encrypted ? "warn" : (folder.secrettype === "G" || folder.secrettype === "H" ? "accent" : "subtle");
    head.appendChild(makeBadge(KEY_LABELS[folder.secrettype] || folder.secrettype || "?", typeCls));

    if (disconnected) {
      head.appendChild(makeBadge("已断开", "subtle"));
    } else if (folder.error) {
      head.appendChild(makeBadge(`错误: ${folder.error}`, "danger"));
    } else if (folder.paused) {
      head.appendChild(makeBadge("已暂停", "warn"));
    } else {
      head.appendChild(makeBadge("同步中", "ok"));
    }

    if (folder.selectivesync) {
      head.appendChild(makeBadge("选择性同步", "subtle"));
    }

    const pathEl = document.createElement("div");
    pathEl.className = "folder-path mono";
    pathEl.textContent = folder.path || "(未挂载本地目录)";

    main.appendChild(head);
    main.appendChild(pathEl);

    const meta = document.createElement("div");
    meta.className = "folder-meta";
    if (!disconnected) {
      const peersSpan = document.createElement("span");
      peersSpan.textContent = `在线对端: ${folder.onlinepeerscount || 0}`;
      const syncSpan = document.createElement("span");
      syncSpan.textContent = `最近同步: ${formatTime(folder.lastsync)}`;
      meta.appendChild(peersSpan);
      meta.appendChild(syncSpan);
    }

    const actions = document.createElement("div");
    actions.className = "folder-actions";

    if (!disconnected) {
      const rescanBtn = document.createElement("button");
      rescanBtn.className = "btn ghost compact-btn";
      rescanBtn.type = "button";
      rescanBtn.textContent = "重扫";
      rescanBtn.addEventListener("click", async () => {
        try {
          await api("POST", `/api/v2/folders/${encodeURIComponent(folder.id)}/rescan`);
          toast(`已触发重扫: ${folder.name}`);
        } catch (err) {
          toast(err.message, true);
        }
      });

      const pauseBtn = document.createElement("button");
      pauseBtn.className = "btn ghost compact-btn";
      pauseBtn.type = "button";
      pauseBtn.textContent = folder.paused ? "恢复" : "暂停";
      pauseBtn.addEventListener("click", async () => {
        try {
          await api("PATCH", `/api/v2/folders/${encodeURIComponent(folder.id)}`, { paused: !folder.paused });
          toast(folder.paused ? `已恢复: ${folder.name}` : `已暂停: ${folder.name}`);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      });

      actions.appendChild(rescanBtn);
      actions.appendChild(pauseBtn);
    }

    if (disconnected) {
      const connBtn = document.createElement("button");
      connBtn.className = "btn primary compact-btn";
      connBtn.type = "button";
      connBtn.textContent = "连接目录";
      connBtn.addEventListener("click", async () => {
        connBtn.disabled = true;
        try {
          // The browser may be running on a different OS than the daemon.
          // Ask the server for a safe suggestion; the user can still select
          // an existing directory manually for a disconnected share.
          const suggested = await suggestedFolderPath(folder.name || folder.id, true);
          const target = window.prompt(`为 “${folder.name || folder.id}” 输入已存在的本地目录绝对路径：`, suggested);
          if (!target || !target.trim()) return;
          await api("PATCH", `/api/v2/folders/${encodeURIComponent(folder.id)}`, { path: target.trim() });
          toast(`已连接目录: ${folder.name}`);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        } finally {
          connBtn.disabled = false;
        }
      });
      actions.appendChild(connBtn);
    }

    const detailBtn = document.createElement("button");
    detailBtn.className = "btn compact-btn";
    detailBtn.type = "button";
    detailBtn.textContent = disconnected ? "密钥" : "管理";
    detailBtn.addEventListener("click", () => openFolderDetail(folder.id, "keys"));
    actions.appendChild(detailBtn);

    row.appendChild(main);
    row.appendChild(meta);
    row.appendChild(actions);
    return row;
  }

  function renderFolders() {
    const q = $("folder-search").value.trim().toLowerCase();
    const filterFn = (f) => !q
      || (f.name || "").toLowerCase().includes(q)
      || (f.path || "").toLowerCase().includes(q)
      || (f.secrettype || "").toLowerCase().includes(q);

    const active = state.folders.filter(filterFn);
    const list = $("folders-list");
    list.replaceChildren();
    $("folders-empty").classList.toggle("hidden", state.folders.length > 0);
    if (state.folders.length > 0 && active.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state muted";
      empty.textContent = "没有匹配的共享目录";
      list.appendChild(empty);
    } else {
      for (const f of active) list.appendChild(renderFolderRow(f, false));
    }

    const discSection = $("disconnected-section");
    const discList = $("disconnected-list");
    discList.replaceChildren();
    if (state.disconnected.length > 0) {
      discSection.classList.remove("hidden");
      for (const f of state.disconnected) discList.appendChild(renderFolderRow(f, true));
    } else {
      discSection.classList.add("hidden");
    }
  }

  async function refreshAll(silent = false) {
    try {
      const [client, settings, foldersData] = await Promise.all([
        api("GET", "/api/v2/client"),
        api("GET", "/api/v2/client/settings"),
        api("GET", "/api/v2/folders"),
      ]);
      state.client = client;
      state.settings = settings;
      state.folders = foldersData.folders || [];
      state.disconnected = foldersData.disconnectedfolders || [];
      $("modal-auth").classList.add("hidden");
      renderHeaderAndStats();
      renderFolders();
      openRequestedDiagnostics();
    } catch (err) {
      if (!silent && err.message !== "需要认证") {
        toast(`加载失败: ${err.message}`, true);
      }
    }
  }

  function openModal(id) {
    $(id).classList.remove("hidden");
  }

  function closeModal(id) {
    $(id).classList.add("hidden");
    if (id === "modal-detail") {
      state.activeFolderId = null;
      state.activeFolderDetail = null;
      state.peerRequest = null;
    }
  }

  function setAddMode(mode) {
    state.addMode = mode;
    document.querySelectorAll("[data-add-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.addMode === mode);
    });
    $("add-create-fields").classList.toggle("hidden", mode !== "create");
    $("add-join-fields").classList.toggle("hidden", mode !== "join");
    updateJoinKeyHint();
  }

  function updateJoinKeyHint() {
    const raw = $("add-secret").value.trim();
    const badge = $("detected-key-badge");
    const selInput = $("add-selective");
    const selWrap = $("wrap-add-selective");
    if (state.addMode !== "join" || !raw) {
      delete badge.dataset.kind;
      badge.classList.add("hidden");
      selInput.disabled = false;
      selWrap.classList.remove("muted");
      return;
    }
    if (/^https?:\/\//i.test(raw)) {
      if (badge.dataset.kind !== "folder-link") $("add-force").checked = false;
      badge.dataset.kind = "folder-link";
      badge.textContent = "浏览器链接";
      badge.className = "badge ok";
      selInput.disabled = false;
      selWrap.classList.remove("muted");
      return;
    }
    delete badge.dataset.kind;
    const prefix = raw[0];
    const expectedLen = { A: 33, B: 33, D: 33, F: 33, M: 33, E: 59, G: 53, H: 53 }[prefix];
    badge.classList.remove("hidden");
    if (expectedLen && raw.length === expectedLen) {
      badge.textContent = KEY_LABELS[prefix] || prefix;
      badge.className = "badge ok";
    } else if (expectedLen) {
      badge.textContent = `${prefix} 密钥应为 ${expectedLen} 字符（当前 ${raw.length}）`;
      badge.className = "badge warn";
    } else {
      badge.textContent = "不支持的密钥前缀";
      badge.className = "badge danger";
    }
    const isF = prefix === "F";
    if (isF) selInput.checked = false;
    selInput.disabled = isF;
    selWrap.classList.toggle("muted", isF);
  }

  async function openFolderDetail(folderId, tab = "keys") {
    if (state.activeFolderId !== folderId) {
      state.activeFiles = [];
      state.activeFolderDetail = null;
      state.fileRequest = null;
      $("file-search").value = "";
      $("files-list").replaceChildren();
    }
    state.activeFolderId = folderId;
    state.peerRequest = null;
    $("detail-sync-mode").textContent = "—";
    $("pref-selective").disabled = true;
    $("pref-selective").checked = false;
    $("form-prefs").querySelector('button[type="submit"]').disabled = true;
    $("peers-list").replaceChildren();
    $("peers-error").classList.add("hidden");
    $("btn-remove-linked-folder").classList.add("hidden");
    openModal("modal-detail");
    setDetailTab(tab);
    try {
      const [detail, prefs] = await Promise.all([
        api("GET", `/api/v2/folders/${encodeURIComponent(folderId)}`),
        api("GET", `/api/v2/folders/${encodeURIComponent(folderId)}/prefs`),
      ]);
      if (state.activeFolderId !== folderId) return;
      state.activeFolderDetail = detail;
      if (state.activeDetailTab === "files") renderFilesTable();
      api("GET", "/api/v2/master").then((master) => {
        if (state.activeFolderId === folderId) {
          $("btn-remove-linked-folder").classList.toggle("hidden", !master.active);
        }
      }).catch(() => {});
      $("detail-title").textContent = detail.name || detail.id;
      $("detail-subtitle").textContent = detail.path || "(已断开)";
      renderSyncMode(detail);
      $("key-type-label").textContent = KEY_LABELS[detail.type] || detail.type || "—";
      $("key-secret").textContent = detail.secret || "—";
      $("folder-link-options").classList.toggle("hidden",
        !(state.client?.link_url || state.client?.link_domain) || !detail.path || detail.type === "F" || detail.type === "M");
      $("folder-link-write").classList.toggle("hidden", !detail.iswritable);
      $("folder-link-output").classList.add("hidden");
      $("folder-link-output").value = "";
      $("folder-link-hosts").value = "";
      $("key-rosecret").textContent = detail.rosecret || "—";
      const encRow = $("key-encrypt-row");
      if (detail.encryptsecret) {
        encRow.classList.remove("hidden");
        $("key-encryptsecret").textContent = detail.encryptsecret;
      } else {
        encRow.classList.add("hidden");
        $("key-encryptsecret").textContent = "";
      }

      $("pref-paused").checked = Boolean(prefs.paused);
      $("pref-searchlan").checked = Boolean(prefs.searchlan);
      $("pref-searchdht").checked = Boolean(prefs.searchdht);
      $("pref-usetracker").checked = Boolean(prefs.usetracker);
      $("pref-relay").checked = Boolean(prefs.relay);
      $("pref-usehosts").checked = Boolean(prefs.usehosts);
      $("pref-deletetotrash").checked = Boolean(prefs.deletetotrash);
      $("pref-override").checked = Boolean(prefs.override);
      $("pref-placeholders").checked = Boolean(prefs.placeholders);
      $("pref-priority").value = String(prefs.transferpriority ?? 0);
      $("form-prefs").querySelector('button[type="submit"]').disabled = false;

      if (tab !== "keys") {
        await loadDetailTab(tab);
      }
    } catch (err) {
      toast(`读取详情失败: ${err.message}`, true);
    }
  }

  function renderSyncMode(detail) {
    $("detail-sync-mode").textContent = !detail.path ? "已断开"
      : detail.selectivesync ? "选择性同步" : "完整同步";
    $("pref-selective").checked = Boolean(detail.selectivesync);
    $("pref-selective").disabled = !detail.path || detail.type === "F" || detail.type === "M";
  }

  function setDetailTab(tab) {
    if (state.activeDetailTab !== tab) {
      state.peerRequest = null;
      state.fileRequest = null;
    }
    state.activeDetailTab = tab;
    document.querySelectorAll("[data-detail-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.detailTab === tab);
    });
    ["keys", "files", "peers", "hosts", "archive"].forEach((name) => {
      $(`tab-${name}`).classList.toggle("hidden", name !== tab);
    });
  }

  async function loadDetailTab(tab) {
    const fid = state.activeFolderId;
    if (!fid) return;
    try {
      if (tab === "files") {
        const request = state.fileRequest = {};
        const res = await api("GET", `/api/v2/folders/${encodeURIComponent(fid)}/files`);
        if (state.fileRequest !== request || state.activeFolderId !== fid || state.activeDetailTab !== "files") return;
        state.activeFiles = res.files || [];
        renderFilesTable();
      } else if (tab === "peers") {
        await refreshPeers();
      } else if (tab === "hosts") {
        const res = await api("GET", `/api/v2/folders/${encodeURIComponent(fid)}/knownhosts`);
        renderHostsTable(res.knownhosts || []);
      } else if (tab === "archive") {
        const res = await api("GET", `/api/v2/folders/${encodeURIComponent(fid)}/archive`);
        renderArchiveTable(res.versions || []);
      }
    } catch (err) {
      if (state.activeFolderId === fid && state.activeDetailTab === tab) toast(err.message, true);
    }
  }

  function fileTreeRows(files, query, expanded) {
    const nodes = new Map();
    for (const item of files) if (item.path) nodes.set(item.path, item);
    // Build missing ancestors even when the API returns only file entries.
    for (const path of nodes.keys()) {
      const slash = path.lastIndexOf("/");
      if (slash < 0) continue;
      const parent = path.slice(0, slash);
      if (!nodes.has(parent)) nodes.set(parent, {path: parent, type: 2});
    }

    // Include ancestors of search matches without changing the saved tree.
    const visible = new Set();
    if (query) {
      for (const path of nodes.keys()) {
        if (!path.toLowerCase().includes(query)) continue;
        for (let part = path; part && !visible.has(part); part = part.slice(0, Math.max(0, part.lastIndexOf("/")))) {
          visible.add(part);
        }
      }
    }
    const children = new Map();
    for (const [path, item] of nodes) {
      if (query && !visible.has(path)) continue;
      const parent = path.slice(0, Math.max(0, path.lastIndexOf("/")));
      if (!children.has(parent)) children.set(parent, []);
      children.get(parent).push(item);
    }
    for (const list of children.values()) {
      list.sort((a, b) => (b.type === 2) - (a.type === 2) || a.path.localeCompare(b.path));
    }
    const rows = [];
    const stack = (children.get("") || []).map(item => ({item, depth: 0})).reverse();
    while (stack.length) {
      const row = stack.pop();
      rows.push(row);
      const nested = children.get(row.item.path);
      if (nested && (query || expanded.has(row.item.path))) {
        for (let i = nested.length - 1; i >= 0; i--) {
          stack.push({item: nested[i], depth: row.depth + 1});
        }
      }
    }
    return rows;
  }

  function renderFilesTable() {
    const wrap = $("files-list");
    const q = $("file-search").value.trim().toLowerCase();
    const selective = Boolean(state.activeFolderDetail && state.activeFolderDetail.selectivesync);
    const fid = state.activeFolderId;
    const expanded = state.expandedFileFolders.get(fid) || new Set();
    const rows = fileTreeRows(state.activeFiles, q, expanded);
    wrap.replaceChildren();
    if (!rows.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "暂无已索引文件";
      wrap.appendChild(p);
      return;
    }
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["路径", "类型", "大小", "进度", ...(selective ? ["选择性同步"] : [])].forEach((title) => {
      const th = document.createElement("th");
      th.textContent = title;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    const typeName = { 1: "文件", 2: "目录", 3: "符号链接" };
    for (const {item, depth} of rows) {
      const tr = document.createElement("tr");
      tr.dataset.filePath = item.path;
      const tdPath = document.createElement("td");
      tdPath.className = "mono break-all";
      tdPath.title = item.path;
      tdPath.style.paddingInlineStart = `${0.65 + Math.min(depth, 20) * 0.9}rem`;
      const name = item.path.slice(item.path.lastIndexOf("/") + 1);
      if (item.type === 2 && !q) {
        const toggle = document.createElement("button");
        toggle.type = "button";
        toggle.className = "btn ghost compact-btn file-expand";
        toggle.setAttribute("aria-expanded", String(expanded.has(item.path)));
        toggle.setAttribute("aria-label", item.path);
        toggle.textContent = `${expanded.has(item.path) ? "▾" : "▸"} ${name}`;
        toggle.addEventListener("click", () => {
          if (expanded.has(item.path)) expanded.delete(item.path);
          else expanded.add(item.path);
          if (expanded.size) state.expandedFileFolders.set(fid, expanded);
          else state.expandedFileFolders.delete(fid);
          renderFilesTable();
          Array.from(wrap.querySelectorAll(".file-expand"))
            .find(button => button.closest("tr").dataset.filePath === item.path)?.focus();
        });
        tdPath.appendChild(toggle);
      } else {
        tdPath.textContent = item.link ? `${name} -> ${item.link}` : name;
      }

      const tdType = document.createElement("td");
      tdType.textContent = typeName[item.type] || String(item.type);

      const tdSize = document.createElement("td");
      tdSize.className = "mono";
      tdSize.textContent = item.type === 1 ? formatBytes(item.size) : "—";

      const tdProg = document.createElement("td");
      if (item.type === 1) {
        const bar = document.createElement("span");
        bar.className = "progress-bar";
        const fill = document.createElement("div");
        fill.className = "progress-fill";
        fill.style.width = `${Math.max(0, Math.min(100, item.progress || 0))}%`;
        bar.appendChild(fill);
        tdProg.appendChild(bar);
        tdProg.appendChild(document.createTextNode(`${item.progress || 0}%`));
      } else {
        tdProg.textContent = "—";
      }

      tr.append(tdPath, tdType, tdSize, tdProg);
      if (selective) {
        const tdSel = document.createElement("td");
        if (item.type === 1) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn ghost compact-btn";
          btn.textContent = item.selectedfordownload ? "取消下载" : "下载";
          btn.addEventListener("click", async () => {
            if (state.activeFolderId !== fid) return;
            try {
              await api(
                "PATCH",
                `/api/v2/folders/${encodeURIComponent(fid)}/files/${encodeURIComponent(item.id)}`,
                { download: !item.selectedfordownload },
              );
              toast(item.selectedfordownload ? "已取消选择" : "已加入下载");
              if (state.activeFolderId === fid && state.activeDetailTab === "files") await loadDetailTab("files");
            } catch (err) {
              toast(err.message, true);
            }
          });
          tdSel.appendChild(btn);
        }
        tr.appendChild(tdSel);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  async function refreshPeers() {
    const fid = state.activeFolderId;
    if (!fid || state.activeDetailTab !== "peers" || state.peerRequest) return;
    const request = {};
    state.peerRequest = request;
    try {
      const result = await api("GET", `/api/v2/folders/${encodeURIComponent(fid)}/peers`);
      if (state.peerRequest === request) renderPeersTable(result.peers);
    } catch (err) {
      if (state.peerRequest === request) {
        const error = $("peers-error");
        error.textContent = `读取对端失败: ${err.message}`;
        error.classList.remove("hidden");
        $("peers-list").querySelector(".peers-empty")?.remove();
      }
    } finally {
      if (state.peerRequest === request) state.peerRequest = null;
    }
  }

  function renderPeersTable(peers) {
    const wrap = $("peers-list");
    $("peers-error").classList.add("hidden");
    if (!peers.length) {
      const p = document.createElement("p");
      p.className = "muted peers-empty";
      p.textContent = "暂无已知对端记录";
      wrap.replaceChildren(p);
      return;
    }
    let table = wrap.querySelector("table");
    if (!table) {
      table = document.createElement("table");
      table.className = "data-table";
      const head = table.createTHead().insertRow();
      ["设备", "状态", "地址", "传输", "Peer ID", "最近活跃"].forEach((label) => {
        const th = document.createElement("th");
        th.scope = "col";
        th.textContent = label;
        head.appendChild(th);
      });
      table.createTBody();
      wrap.replaceChildren(table);
    }
    const body = table.tBodies[0];
    const old = new Map(Array.from(body.rows, row => [row.dataset.peerId, row]));
    for (const peer of peers) {
      const row = old.get(peer.id) || body.insertRow();
      old.delete(peer.id);
      row.dataset.peerId = peer.id;
      if (!row.cells.length) {
        for (let index = 0; index < 6; index++) row.insertCell();
        row.cells[1].appendChild(makeBadge(""));
      }
      const [name, status, address, transport, id, seen] = row.cells;
      const shortId = `${peer.id.slice(0, 10)}…${peer.id.slice(-6)}`;
      const addressOnly = peer.discovered && peer.id.startsWith("addr:");
      name.textContent = peer.name || (addressOnly ? peer.address || "未知设备" : shortId);
      const badge = status.firstElementChild;
      badge.textContent = peer.online ? "在线" : (peer.discovered ? "已发现" : "离线");
      badge.className = peer.online ? "badge ok" : "badge subtle";
      address.className = "mono";
      address.textContent = peer.address || "—";
      transport.textContent = peer.transport || "—";
      id.className = "mono break-all";
      id.textContent = addressOnly ? "—" : peer.id;
      seen.textContent = formatTime(peer.lastseen);
    }
    for (const row of old.values()) row.remove();
  }

  function renderHostsTable(hosts) {
    const wrap = $("hosts-list");
    wrap.replaceChildren();
    if (!hosts.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "尚未配置已知主机";
      wrap.appendChild(p);
      return;
    }
    const table = document.createElement("table");
    table.className = "data-table";
    const tbody = document.createElement("tbody");
    for (const item of hosts) {
      const tr = document.createElement("tr");
      const tdHost = document.createElement("td");
      tdHost.className = "mono";
      tdHost.textContent = item.host.includes(":") ? `[${item.host}]:${item.port}` : `${item.host}:${item.port}`;
      const tdAct = document.createElement("td");
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn danger compact-btn";
      rmBtn.textContent = "移除";
      rmBtn.addEventListener("click", async () => {
        try {
          await api(
            "DELETE",
            `/api/v2/folders/${encodeURIComponent(state.activeFolderId)}/knownhosts/${encodeURIComponent(item.id)}`,
          );
          toast("已移除主机");
          await loadDetailTab("hosts");
        } catch (err) {
          toast(err.message, true);
        }
      });
      tdAct.appendChild(rmBtn);
      tr.append(tdHost, tdAct);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  function renderArchiveTable(versions) {
    const wrap = $("archive-list");
    wrap.replaceChildren();
    if (!versions.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "暂无归档版本";
      wrap.appendChild(p);
      return;
    }
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["路径", "原因", "大小", "归档时间", "操作"].forEach((t) => {
      const th = document.createElement("th");
      th.textContent = t;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const v of versions) {
      const tr = document.createElement("tr");
      const tdPath = document.createElement("td");
      tdPath.className = "mono break-all";
      tdPath.textContent = v.path;
      const tdReason = document.createElement("td");
      tdReason.textContent = v.reason || "—";
      const tdSize = document.createElement("td");
      tdSize.className = "mono";
      tdSize.textContent = formatBytes(v.size);
      const tdAt = document.createElement("td");
      tdAt.textContent = formatTime(v.archived_at);
      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn compact-btn";
      btn.textContent = "恢复";
      btn.addEventListener("click", async () => {
        try {
          await api(
            "POST",
            `/api/v2/folders/${encodeURIComponent(state.activeFolderId)}/archive/${encodeURIComponent(v.id)}/restore`,
            { replace: true },
          );
          toast(`已恢复: ${v.path}`);
          await loadDetailTab("archive");
        } catch (err) {
          toast(err.message, true);
        }
      });
      tdAct.appendChild(btn);
      tr.append(tdPath, tdReason, tdSize, tdAt, tdAct);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  function parseHostInput(raw) {
    const s = raw.trim();
    if (s.startsWith("[")) {
      const idx = s.indexOf("]:");
      if (idx <= 1) throw new Error("请输入合法的 [IPv6]:port");
      return { host: s.slice(1, idx), port: Number(s.slice(idx + 2)) };
    }
    const idx = s.lastIndexOf(":");
    if (idx <= 0) throw new Error("请输入合法的 host:port");
    return { host: s.slice(0, idx), port: Number(s.slice(idx + 1)) };
  }

  function setMasterMode(mode) {
    state.masterMode = mode;
    document.querySelectorAll("[data-master-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.masterMode === mode);
    });
    $("master-create-fields").classList.toggle("hidden", mode !== "create");
    $("master-join-fields").classList.toggle("hidden", mode !== "join");
  }

  async function refreshMasterModal() {
    try {
      const status = await api("GET", "/api/v2/master");
      $("master-unlinked").classList.toggle("hidden", Boolean(status.active));
      $("master-linked").classList.toggle("hidden", !status.active);
      if (!status.active) {
        $("master-init-defmode").value = String(status.defaultsynclevel ?? 0);
        if (state.settings && state.settings.devicename && !$("master-identity-name").value) {
          $("master-identity-name").value = state.settings.devicename;
        }
        return;
      }
      $("master-linked-name").textContent = status.identity_name || "(正在同步身份…)";
      const badge = $("master-status-badge");
      badge.textContent = status.status === 2 ? "已连接" : "搜索中";
      badge.className = "badge " + (status.status === 2 ? "ok" : "warn");
      $("master-key-secret").textContent = status.secret || "—";
      $("master-defmode").value = String(status.defaultsynclevel ?? 0);

      const devData = await api("GET", "/api/v2/master/devices");
      renderMasterDevices(devData.devices || []);
    } catch (err) {
      toast(`加载设备关联状态失败: ${err.message}`, true);
    }
  }

  function renderMasterDevices(devices) {
    const wrap = $("master-devices-list");
    wrap.replaceChildren();
    if (!devices.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "暂无已关联设备记录";
      wrap.appendChild(p);
      return;
    }
    const modeText = { 0: "断开", 1: "选择性", 2: "全量" };
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["设备名称", "状态", "默认模式", "设备 ID", "最近活跃", "操作"].forEach((t) => {
      const th = document.createElement("th");
      th.textContent = t;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const dev of devices) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = dev.name + (dev.self ? " (本机)" : "");
      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(dev.online ? "在线" : "离线", dev.online ? "ok" : "subtle"));
      const tdMode = document.createElement("td");
      tdMode.textContent = modeText[dev.defaultsynclevel] ?? String(dev.defaultsynclevel);
      const tdId = document.createElement("td");
      tdId.className = "mono";
      tdId.textContent = `${dev.id.slice(0, 10)}…`;
      const tdSeen = document.createElement("td");
      tdSeen.textContent = formatTime(dev.lastseen);
      const tdAct = document.createElement("td");
      const rnBtn = document.createElement("button");
      rnBtn.type = "button";
      rnBtn.className = "btn ghost compact-btn";
      rnBtn.textContent = "改名";
      rnBtn.addEventListener("click", async () => {
        const nextName = window.prompt("输入新设备名称：", dev.name);
        if (!nextName || !nextName.trim()) return;
        try {
          await api("PATCH", `/api/v2/master/devices/${encodeURIComponent(dev.id)}`, { name: nextName.trim() });
          toast("已更新设备名称");
          await refreshMasterModal();
          await refreshAll(true);
        } catch (err) {
          toast(err.message, true);
        }
      });
      tdAct.appendChild(rnBtn);
      tr.append(tdName, tdSt, tdMode, tdId, tdSeen, tdAct);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  const JOB_STATE_LABELS = {
    0: ["无效", "subtle"],
    1: ["等待提交", "subtle"],
    3: ["传输中", "accent"],
    7: ["提供数据", "ok"],
    10: ["已完成", "ok"],
    11: ["已过期", "warn"],
    12: ["错误", "danger"],
  };

  function setJobsTab(tab) {
    document.querySelectorAll("[data-jobs-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.jobsTab === tab);
    });
    ["send", "receive", "list"].forEach((name) => {
      $(`jobs-pane-${name}`).classList.toggle("hidden", name !== tab);
    });
  }

  async function refreshJobsModal() {
    try {
      const res = await api("GET", "/api/v2/jobs");
      const jobs = res.jobs || [];
      $("jobs-count-badge").textContent = String(jobs.length);
      if (res.path) {
        $("jobs-default-path-hint").textContent = `默认接收目录: ${res.path}`;
        $("job-recv-path").placeholder = res.path;
      }
      renderJobsTable(jobs);
    } catch (err) {
      toast(`加载文件传输任务失败: ${err.message}`, true);
    }
  }

  function renderJobsTable(jobs) {
    const wrap = $("jobs-list-wrap");
    wrap.replaceChildren();
    if (!jobs.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "暂无一次性文件传输任务";
      wrap.appendChild(p);
      return;
    }
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["角色", "名称", "状态", "大小 / 进度", "有效期", "操作"].forEach((t) => {
      const th = document.createElement("th");
      th.textContent = t;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const job of jobs) {
      const tr = document.createElement("tr");
      const tdRole = document.createElement("td");
      tdRole.appendChild(makeBadge(job.master ? "发送" : "接收", job.master ? "accent" : "subtle"));

      const tdName = document.createElement("td");
      tdName.className = "break-all";
      tdName.textContent = job.name || job.id;

      const tdState = document.createElement("td");
      const [label, cls] = JOB_STATE_LABELS[job.state] || [String(job.state), "subtle"];
      tdState.appendChild(makeBadge(label, cls));

      const tdProg = document.createElement("td");
      tdProg.className = "mono";
      tdProg.textContent = `${formatBytes(job.size || 0)} · ${job.progress || 0}%`;

      const tdExp = document.createElement("td");
      tdExp.textContent = job.expiration ? formatTime(job.expiration) : "永不过期";

      const tdAct = document.createElement("td");
      if (job.link && job.master && job.state === 7) {
        const cpBtn = document.createElement("button");
        cpBtn.type = "button";
        cpBtn.className = "btn ghost compact-btn";
        cpBtn.textContent = "复制链接";
        cpBtn.addEventListener("click", () => copyText(job.link));
        tdAct.appendChild(cpBtn);
      }
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn danger compact-btn";
      rmBtn.textContent = "移除";
      rmBtn.addEventListener("click", async () => {
        try {
          await api("DELETE", `/api/v2/jobs/${encodeURIComponent(job.id)}`);
          toast("已移除传输任务");
          await refreshJobsModal();
        } catch (err) {
          toast(err.message, true);
        }
      });
      tdAct.appendChild(rmBtn);

      tr.append(tdRole, tdName, tdState, tdProg, tdExp, tdAct);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  const advancedRoles = {
    owner: "所有者", pending: "待审批", denied: "申请已拒绝", read: "只读", write: "读写", revoked: "已撤销",
  };
  let advancedBusy = false;
  let advancedSelected = "";
  let advancedSequence = 0;

  function advancedMode() {
    const joining = $("advanced-mode").value === "join";
    $("advanced-join-fields").classList.toggle("hidden", !joining);
    $("advanced-invite-input").required = joining;
    $("advanced-submit").textContent = joining ? "申请加入" : "创建高级共享";
  }

  function resetAdvancedInvite() {
    $("advanced-invite-output").value = "";
    $("advanced-invite-result").classList.add("hidden");
  }

  function advancedRow(person, pending, id) {
    const row = document.createElement("div");
    row.className = "folder-row";
    row.dataset.member = person.id;
    row.dataset.role = pending ? "pending" : person.role;
    const identity = document.createElement("div");
    identity.className = "folder-main";
    const name = document.createElement("strong");
    name.textContent = person.name || "未命名设备";
    const detail = document.createElement("div");
    detail.className = "muted";
    detail.textContent = (pending ? "待审批" : advancedRoles[person.role]) + " · …" + person.id.slice(-12);
    detail.title = person.id;
    identity.append(name, detail);
    const buttons = document.createElement("div");
    buttons.className = "folder-actions";
    function addButton(label, action, role) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = ["deny", "revoke"].includes(action) ? "btn danger compact-btn" : "btn compact-btn";
      button.textContent = label;
      button.dataset.action = action;
      if (role) button.dataset.role = role;
      button.addEventListener("click", () => {
        if (advancedBusy || id !== advancedSelected) return;
        if ((["deny", "revoke"].includes(action) || (action === "role" && role === "write") ||
             (action === "approve" && role === "write")) &&
            !window.confirm(label + "：" + name.textContent + "？")) return;
        advancedAction(async () => {
          const payload = {member: person.id, action};
          if (role) payload.role = role;
          await api("POST", "/api/v2/advanced/" + encodeURIComponent(id) + "/members", payload);
          await refreshAdvanced();
        });
      });
      buttons.append(button);
    }
    if (pending) {
      addButton("批准为只读", "approve", "read");
      addButton("批准为读写", "approve", "write");
      addButton("拒绝申请", "deny");
    } else if (person.role === "read" || person.role === "write") {
      const write = person.role === "read";
      addButton(write ? "改为读写" : "改为只读", "role", write ? "write" : "read");
      addButton("撤销访问", "revoke");
    }
    row.append(identity, buttons);
    return row;
  }

  async function refreshAdvanced(preferred = advancedSelected) {
    const seq = ++advancedSequence;
    const {shares} = await api("GET", "/api/v2/advanced");
    if (seq !== advancedSequence) return;
    const select = $("advanced-shares");
    select.replaceChildren();
    for (const share of shares) {
      const option = document.createElement("option");
      option.value = share.id;
      option.textContent = share.path || share.name || share.id;
      select.append(option);
    }
    const selected = shares.find(item => item.id === preferred) || shares[0];
    const id = selected?.id || "";
    if (id !== advancedSelected) resetAdvancedInvite();
    advancedSelected = id;
    if (id) select.value = id;
    $("advanced-status").dataset.role = selected?.role || "";
    $("advanced-status").textContent = selected ? advancedRoles[selected.role] : "还没有高级共享";
    $("advanced-owner").classList.toggle("hidden", selected?.role !== "owner");
    const requests = $("advanced-requests");
    const members = $("advanced-members");
    requests.replaceChildren();
    members.replaceChildren();
    if (selected?.role !== "owner") return;
    const base = "/api/v2/advanced/" + encodeURIComponent(id);
    const [pending, enrolled] = await Promise.all([
      api("GET", base + "/requests"), api("GET", base + "/members"),
    ]);
    if (seq !== advancedSequence) return;
    if (!pending.requests.length) requests.textContent = "暂无待审批请求";
    for (const person of pending.requests) requests.append(advancedRow(person, true, id));
    if (!enrolled.members.length) members.textContent = "暂无已批准的成员";
    for (const person of enrolled.members) members.append(advancedRow(person, false, id));
  }

  async function advancedAction(action) {
    if (advancedBusy) return;
    advancedBusy = true;
    $("advanced-shares").disabled = true;
    $("advanced-submit").disabled = true;
    $("advanced-error").textContent = "";
    try {
      await action();
    } catch (err) {
      $("advanced-error").textContent = err.message;
    } finally {
      advancedBusy = false;
      $("advanced-shares").disabled = false;
      $("advanced-submit").disabled = false;
    }
  }

  function bindAdvanced() {
    $("btn-advanced").addEventListener("click", () => {
      openModal("modal-advanced");
      resetAdvancedInvite();
      advancedAction(() => refreshAdvanced());
    });
    $("advanced-mode").addEventListener("change", advancedMode);
    $("advanced-refresh").addEventListener("click", () => advancedAction(() => refreshAdvanced()));
    $("advanced-shares").addEventListener("change", (event) => {
      resetAdvancedInvite();
      advancedAction(() => refreshAdvanced(event.target.value));
    });
    $("advanced-form").addEventListener("submit", (event) => {
      event.preventDefault();
      advancedAction(async () => {
        const payload = {path: $("advanced-path").value.trim()};
        if ($("advanced-mode").value === "join") {
          payload.invite = $("advanced-invite-input").value.trim();
          const address = $("advanced-address").value.trim();
          if (address) payload.address = address;
        }
        const result = await api("POST", "/api/v2/advanced", payload);
        $("advanced-form").reset();
        advancedMode();
        await refreshAdvanced(result.id);
        await refreshAll(true);
      });
    });
    $("advanced-generate").addEventListener("click", () => {
      advancedAction(async () => {
        const route = "/api/v2/advanced/" + encodeURIComponent(advancedSelected) + "/invites";
        const {invite} = await api("POST", route, {});
        $("advanced-invite-output").value = invite;
        $("advanced-invite-result").classList.remove("hidden");
      });
    });
    $("advanced-copy").addEventListener("click", () => copyText($("advanced-invite-output").value));
  }

  let diagnosticBusy = false;
  let diagnosticRefreshPending = false;
  let diagnosticGeneration = 0;

  async function diagnosticAction(action) {
    if (diagnosticBusy) return;
    diagnosticBusy = true;
    $("diagnostics-error").textContent = "";
    try { await action(); }
    catch (error) { $("diagnostics-error").textContent = error.message; }
    finally {
      diagnosticBusy = false;
      if (diagnosticRefreshPending) {
        diagnosticRefreshPending = false;
        if (!$("modal-diagnostics").classList.contains("hidden")) {
          void diagnosticAction(refreshDiagnostics);
        }
      }
    }
  }

  function requestDiagnosticRefresh() {
    // Keep the latest explicit filter when an event refresh is already running.
    if (diagnosticBusy) {
      diagnosticRefreshPending = true;
      return;
    }
    return diagnosticAction(refreshDiagnostics);
  }

  function diagnosticRows(id, items, render, empty) {
    const target = $(id);
    target.replaceChildren();
    if (!items.length) target.textContent = empty;
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "folder-row";
      const [text, actions] = render(item);
      const label = document.createElement("span");
      label.textContent = text;
      row.append(label);
      for (const [buttonLabel, callback] of actions || []) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "btn compact-btn";
        button.textContent = buttonLabel;
        button.addEventListener("click", () => diagnosticAction(callback));
        row.append(button);
      }
      target.append(row);
    }
  }

  function drawDiagnosticSeries(id, samples, series) {
    const chart = $(id);
    const ctx = chart.getContext("2d");
    const {width, height} = chart;
    ctx.clearRect(0, 0, width, height);
    for (const [value, color, scale] of series) {
      ctx.beginPath();
      ctx.strokeStyle = color;
      let open = false;
      samples.forEach((sample, index) => {
        const n = value(sample);
        if (n == null) { open = false; return; }
        const x = index * (width - 2) / Math.max(1, samples.length - 1) + 1;
        const y = height - 1 - n * (height - 2) / scale;
        if (open) ctx.lineTo(x, y); else ctx.moveTo(x, y);
        open = true;
      });
      ctx.stroke();
    }
  }

  function drawMetrics(samples) {
    const latest = samples.at(-1);
    const disk = sample => sample.disk_total_bytes ? 100 * sample.disk_used_bytes / sample.disk_total_bytes : null;
    const cpu = sample => sample.cpu_percent;
    $("diagnostics-metrics").textContent = latest ? "CPU（蓝）：" +
      (cpu(latest) == null ? "采样中" : cpu(latest).toFixed(1) + "%") + "；磁盘占用（绿）：" +
      (disk(latest) == null ? "不可用" : disk(latest).toFixed(1) + "%") : "还没有采样数据";
    const cpuMax = Math.max(100, ...samples.map(sample => cpu(sample) || 0));
    drawDiagnosticSeries("diagnostics-chart", samples, [[cpu, "#4f8de0", cpuMax], [disk, "#31986a", 100]]);
    const read = sample => sample.disk_read_bps;
    const write = sample => sample.disk_write_bps;
    const speed = n => n == null ? "不可用" : formatBytes(n) + "/s";
    $("diagnostics-io").textContent = latest ? "磁盘读取（蓝）：" + speed(read(latest)) +
      "；写入（橙）：" + speed(write(latest)) : "";
    const ioMax = Math.max(1, ...samples.map(sample => Math.max(read(sample) || 0, write(sample) || 0)));
    drawDiagnosticSeries("diagnostics-io-chart", samples, [[read, "#4f8de0", ioMax], [write, "#d17d36", ioMax]]);
  }

  async function refreshDiagnostics() {
    const filters = new URLSearchParams({
      q: $("diagnostics-query").value, kind: $("diagnostics-kind").value,
      level: $("diagnostics-level").value, limit: "60",
    });
    const opts = new URLSearchParams({q: $("diagnostics-pref-query").value});
    // Keep one management request in flight alongside the event stream.
    const data = [];
    for (const path of [
      "/client/history?" + filters, "/alerts", "/notifications", "/client/session",
      "/debug/metrics", "/client/preferences?" + opts,
    ]) {
      data.push(await api("GET", "/api/v2" + path));
    }
    const [history, alerts, notices, session, metrics, prefs] = data;
    $("diagnostics-session").textContent = "会话统计起点：" + formatTime(session.since) +
      "；已结束的同步隧道：" + session.completed_tunnels;
    diagnosticRows("diagnostics-history", history.history,
      item => [formatTime(item.time) + " · " + item.message], "无匹配历史");
    diagnosticRows("diagnostics-alerts", alerts.alerts, item => {
      const actions = [];
      if (!item.acknowledged) actions.push(["确认告警", async () => {
        await api("PATCH", "/api/v2/alerts/" + encodeURIComponent(item.id), {acknowledged: true});
        await refreshDiagnostics();
      }]);
      if (item.folder) actions.push(["重扫", async () => {
        await api("POST", "/api/v2/folders/" + encodeURIComponent(item.folder) + "/rescan");
        await refreshDiagnostics();
      }]);
      const folder = [...state.folders, ...state.disconnected].find(folder => folder.id === item.folder);
      const label = folder?.name || item.folder || "节点";
      return [(item.acknowledged ? "已确认 · " : "告警 · ") + label + "：" + item.message +
        "（首次 " + formatTime(item.first_seen) + "；最近 " + formatTime(item.last_seen) + "）", actions];
    }, "无当前告警");
    diagnosticRows("diagnostics-notifications", notices.notifications,
      item => [item.message, [["标为已读", async () => {
        await api("DELETE", "/api/v2/notifications/" + item.id);
        await refreshDiagnostics();
      }]]], "无未读通知");
    diagnosticRows("diagnostics-preferences", prefs.preferences,
      item => [item.name + "：" + item.value + "（默认 " + item.default + "）",
        [["重置", async () => {
          if (!window.confirm("重置 " + item.name + "？")) return;
          await api("POST", "/api/v2/client/preferences/reset", {name: item.name});
          await refreshDiagnostics();
        }]]], "无匹配首选项");
    drawMetrics(metrics.samples);
  }

  async function watchDiagnostics(generation) {
    let after = 0;
    while (generation === diagnosticGeneration && !$("modal-diagnostics").classList.contains("hidden")) {
      try {
        const next = await api("GET", "/api/v2/events?timeout=15&after=" + after);
        if (generation !== diagnosticGeneration || $("modal-diagnostics").classList.contains("hidden")) return;
        after = next.next;
        if (next.events.length || next.truncated) {
          await diagnosticAction(refreshDiagnostics);
        } else {
          const metrics = await api("GET", "/api/v2/debug/metrics");
          if (generation === diagnosticGeneration) drawMetrics(metrics.samples);
        }
      } catch (error) {
        if (generation === diagnosticGeneration) $("diagnostics-error").textContent = error.message;
        return;
      }
    }
  }

  async function openDiagnostics() {
    if (!$("modal-diagnostics").classList.contains("hidden")) return;
    openModal("modal-diagnostics");
    const generation = ++diagnosticGeneration;
    await requestDiagnosticRefresh();
    if (!$("diagnostics-error").textContent) watchDiagnostics(generation);
  }

  // A macOS menu-bar shortcut can request the diagnostics modal without
  // changing the management URL or placing a credential in it. Consume the
  // fragment only after a successful authenticated dashboard refresh.
  function openRequestedDiagnostics() {
    if (location.hash !== "#diagnostics" || !state.client ||
        !$("modal-auth").classList.contains("hidden")) return;
    history.replaceState(null, "", location.pathname + location.search);
    openDiagnostics();
  }

  function bindDiagnostics() {
    $("btn-diagnostics").addEventListener("click", openDiagnostics);
    window.addEventListener("hashchange", openRequestedDiagnostics);
    $("diagnostics-refresh").addEventListener("click", requestDiagnosticRefresh);
    $("diagnostics-filter").addEventListener("submit", event => {
      event.preventDefault();
      requestDiagnosticRefresh();
    });
    $("diagnostics-pref-query").addEventListener("change", requestDiagnosticRefresh);
    $("diagnostics-reset").addEventListener("click", () => diagnosticAction(async () => {
      await api("POST", "/api/v2/client/session/reset", {});
      await refreshDiagnostics();
    }));
    $("diagnostics-export").addEventListener("click", () => diagnosticAction(async () => {
      const {lines} = await api("GET", "/api/v2/debug/log.json?limit=500");
      const url = URL.createObjectURL(new Blob([JSON.stringify(lines, null, 2)], {type: "application/json"}));
      const link = document.createElement("a");
      link.href = url;
      link.download = "rustle-diagnostics.json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }));
    $("diagnostics-prune").addEventListener("click", () => diagnosticAction(async () => {
      if (!window.confirm("删除 24 小时前的结构化诊断日志？")) return;
      await api("DELETE", "/api/v2/debug/log?before=" + Math.floor(Date.now() / 1000 - 86400));
      await refreshDiagnostics();
    }));
  }

  function bindEvents() {
    $("copy-peer-id").addEventListener("click", () => {
      const full = $("copy-peer-id").dataset.fullPeerId;
      if (full) copyText(full);
    });

    $("btn-send-files").addEventListener("click", async () => {
      $("job-send-result").classList.add("hidden");
      $("job-parse-preview").textContent = "";
      setJobsTab("send");
      openModal("modal-jobs");
      await refreshJobsModal();
    });

    document.querySelectorAll("[data-jobs-tab]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tab = btn.dataset.jobsTab;
        setJobsTab(tab);
        if (tab === "list") await refreshJobsModal();
      });
    });

    $("btn-reload-jobs").addEventListener("click", refreshJobsModal);

    $("btn-job-parse").addEventListener("click", async () => {
      const raw = $("job-recv-link").value.trim();
      if (!raw) {
        toast("请先粘贴分享链接", true);
        return;
      }
      try {
        const info = await api("POST", "/api/v2/jobs/parse", { link: raw });
        const statusText = info.expired ? "已过期" : (info.expiration ? `有效期至 ${formatTime(info.expiration)}` : "永不过期");
        $("job-parse-preview").textContent = `${info.name} · ${formatBytes(info.size || 0)} · ${statusText}`;
        if (info.default_path && !$("job-recv-path").value) {
          $("job-recv-path").placeholder = info.default_path;
        }
      } catch (err) {
        $("job-parse-preview").textContent = `解析失败: ${err.message}`;
        toast(err.message, true);
      }
    });

    $("form-job-send").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const paths = $("job-send-paths").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const hosts = $("job-send-hosts").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (!paths.length) {
        toast("请输入至少一个文件或目录路径", true);
        return;
      }
      const payload = {
        paths,
        ttl: Number($("job-send-ttl").value),
        searchlan: $("job-send-lan").checked,
        searchdht: $("job-send-dht").checked,
        usetracker: $("job-send-tracker").checked,
        relay: $("job-send-relay").checked,
        known_hosts: hosts,
      };
      const name = $("job-send-name").value.trim();
      if (name) payload.name = name;
      try {
        const job = await api("POST", "/api/v2/jobs/send", payload);
        $("job-created-link").textContent = job.link || "—";
        $("job-send-result").classList.remove("hidden");
        toast("一次性发送任务已创建");
        await refreshJobsModal();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("form-job-receive").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const link = $("job-recv-link").value.trim();
      const hosts = $("job-recv-hosts").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (!link) {
        toast("请粘贴分享链接", true);
        return;
      }
      const payload = {
        link,
        searchlan: $("job-recv-lan").checked,
        searchdht: $("job-recv-dht").checked,
        usetracker: $("job-recv-tracker").checked,
        relay: $("job-recv-relay").checked,
        known_hosts: hosts,
      };
      const dest = $("job-recv-path").value.trim();
      if (dest) payload.path = dest;
      try {
        await api("POST", "/api/v2/jobs/receive", payload);
        $("job-recv-link").value = "";
        $("job-parse-preview").textContent = "";
        toast("已开始接收文件");
        setJobsTab("list");
        await refreshJobsModal();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-devices").addEventListener("click", async () => {
      setMasterMode("create");
      openModal("modal-devices");
      await refreshMasterModal();
    });

    document.querySelectorAll("[data-master-mode]").forEach((btn) => {
      btn.addEventListener("click", () => setMasterMode(btn.dataset.masterMode));
    });

    $("form-master-init").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const hosts = $("master-hosts").value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      const payload = {
        defaultsynclevel: Number($("master-init-defmode").value),
        searchlan: $("master-lan").checked,
        searchdht: $("master-dht").checked,
        usetracker: $("master-tracker").checked,
        relay: $("master-relay").checked,
        known_hosts: hosts,
      };
      if (state.masterMode === "join") {
        const secret = $("master-secret-input").value.trim();
        if (!secret) {
          toast("请输入 M 密钥", true);
          return;
        }
        if (/^https?:\/\//i.test(secret)) payload.link = secret;
        else payload.secret = secret;
      } else {
        const ident = $("master-identity-name").value.trim();
        if (ident) payload.name = ident;
      }
      try {
        await api("POST", "/api/v2/master", payload);
        toast("身份主共享已启用");
        await refreshMasterModal();
        await refreshAll(true);
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-save-master-defmode").addEventListener("click", async () => {
      try {
        await api("PATCH", "/api/v2/master", { defaultsynclevel: Number($("master-defmode").value) });
        toast("默认同步模式已保存");
        await refreshMasterModal();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-master-disconnect").addEventListener("click", async () => {
      if (!window.confirm("确定要解除此设备的 M 密钥身份关联吗？")) return;
      try {
        await api("DELETE", "/api/v2/master");
        toast("已解除设备关联");
        await refreshMasterModal();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-refresh").addEventListener("click", () => refreshAll());
    $("folder-search").addEventListener("input", renderFolders);
    $("file-search").addEventListener("input", renderFilesTable);
    $("btn-reload-files").addEventListener("click", () => loadDetailTab("files"));

    $("btn-pause").addEventListener("click", async () => {
      if (!state.client) return;
      try {
        await api("PATCH", "/api/v2/client", { paused: !state.client.paused });
        toast(state.client.paused ? "已恢复全局同步" : "已暂停全局同步");
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.dataset.theme;
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      localStorage.setItem("rustle_sync_theme", next);
    });

    let pathHintRequest = 0;
    const openAdd = () => {
      $("form-add-folder").reset();
      $("add-force").checked = true;
      $("add-lan").checked = true;
      $("add-path").placeholder = "";
      const request = ++pathHintRequest;
      setAddMode("create");
      openModal("modal-add");
      suggestedFolderPath("my-share").then((path) => {
        if (request === pathHintRequest) $("add-path").placeholder = path;
      });
    };
    $("btn-add-folder").addEventListener("click", openAdd);
    $("btn-empty-add").addEventListener("click", openAdd);

    document.querySelectorAll("[data-add-mode]").forEach((btn) => {
      btn.addEventListener("click", () => setAddMode(btn.dataset.addMode));
    });
    $("add-secret").addEventListener("input", updateJoinKeyHint);

    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.close));
    });

    document.querySelectorAll(".modal-backdrop").forEach((bg) => {
      bg.addEventListener("click", (ev) => {
        if (ev.target === bg && bg.id !== "modal-auth") closeModal(bg.id);
      });
    });

    document.querySelectorAll("[data-detail-tab]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tab = btn.dataset.detailTab;
        setDetailTab(tab);
        if (tab !== "keys") await loadDetailTab(tab);
      });
    });

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const text = $(btn.dataset.copyTarget).textContent;
        if (text && text !== "—") copyText(text);
      });
    });

    const makeFolderLink = async (readonly) => {
      const id = state.activeFolderId;
      if (!id) return;
      try {
        const hosts = $("folder-link-hosts").value.split(/[\\r\\n,]+/).map((item) => item.trim()).filter(Boolean);
        const info = await api("POST", "/api/v2/folders/" + encodeURIComponent(id) + "/link", {readonly, hosts});
        if (state.activeFolderId !== id) return;
        const output = $("folder-link-output");
        output.value = info.link;
        output.classList.remove("hidden");
        output.select();
      } catch (err) {
        toast(err.message, true);
      }
    };
    $("folder-link-read").addEventListener("click", () => makeFolderLink(true));
    $("folder-link-write").addEventListener("click", () => makeFolderLink(false));

    $("form-add-folder").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const hosts = $("add-hosts").value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      const payload = {
        path: $("add-path").value.trim(),
        force: $("add-force").checked,
        selectivesync: $("add-selective").checked,
        searchlan: $("add-lan").checked,
        searchdht: $("add-dht").checked,
        usetracker: $("add-tracker").checked,
        relay: $("add-relay").checked,
        known_hosts: hosts,
      };
      const name = $("add-name").value.trim();
      if (name) payload.name = name;
      if (state.addMode === "join") {
        const secret = $("add-secret").value.trim();
        if (!secret) {
          toast("请粘贴共享密钥或链接", true);
          return;
        }
        payload.secret = secret;
      } else {
        const mode = $("add-key-mode").value;
        if (mode === "G") payload.version = 4;
        else if (mode === "A") payload.version = 2;
        else if (mode === "D") payload.encrypted = true;
      }
      try {
        const created = await api("POST", "/api/v2/folders", payload);
        closeModal("modal-add");
        toast(`已添加共享: ${created.name || created.id}`);
        await refreshAll();
        await openFolderDetail(created.id, "keys");
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("form-prefs").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fid = state.activeFolderId;
      const detail = state.activeFolderDetail;
      const submit = ev.currentTarget.querySelector('button[type="submit"]');
      if (!fid || !detail || detail.id !== fid || submit.disabled) return;
      submit.disabled = true;
      try {
        const payload = {
          paused: $("pref-paused").checked,
          searchlan: $("pref-searchlan").checked,
          searchdht: $("pref-searchdht").checked,
          usetracker: $("pref-usetracker").checked,
          relay: $("pref-relay").checked,
          usehosts: $("pref-usehosts").checked,
          deletetotrash: $("pref-deletetotrash").checked,
          override: $("pref-override").checked,
          placeholders: $("pref-placeholders").checked,
          transferpriority: Number($("pref-priority").value),
        };
        const selective = $("pref-selective");
        const route = `/api/v2/folders/${encodeURIComponent(fid)}`;
        if (!selective.disabled && selective.checked !== Boolean(detail.selectivesync)) {
          // Use the folder mode transition rather than just persisting a flag.
          // Switching to selective mode must not evict downloaded content.
          const updated = await api("PATCH", route, {
            ...payload, synclevel: selective.checked ? 1 : 2, clear: false,
          });
          if (state.activeFolderId === fid) {
            state.activeFolderDetail = updated;
            renderSyncMode(updated);
            if (state.activeDetailTab === "files") await loadDetailTab("files");
          }
        } else {
          await api("PATCH", route + "/prefs", payload);
        }
        toast("偏好设置已保存");
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      } finally {
        if (state.activeFolderId === fid) submit.disabled = false;
      }
    });

    $("btn-disconnect-folder").addEventListener("click", async () => {
      if (!state.activeFolderId) return;
      const name = state.activeFolderDetail ? state.activeFolderDetail.name : state.activeFolderId;
      if (!window.confirm(`确定要断开共享 “${name}” 吗？（不会删除本地文件）`)) return;
      try {
        await api("DELETE", `/api/v2/folders/${encodeURIComponent(state.activeFolderId)}`);
        closeModal("modal-detail");
        toast(`已断开共享: ${name}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-remove-linked-folder").addEventListener("click", async () => {
      const id = state.activeFolderId;
      const name = state.activeFolderDetail?.name || id;
      if (!id || !window.confirm(
        `确定从「我的设备」中的所有关联设备移除“${name}”吗？这些设备将停止同步此共享，但不会删除已下载的文件。`
      )) return;
      try {
        await api("DELETE", `/api/v2/folders/${encodeURIComponent(id)}?fromalldevices=true`);
        closeModal("modal-detail");
        toast(`已从关联设备的同步列表移除：${name}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("form-add-host").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!state.activeFolderId) return;
      try {
        const parsed = parseHostInput($("host-input").value);
        await api("POST", `/api/v2/folders/${encodeURIComponent(state.activeFolderId)}/knownhosts`, parsed);
        $("host-input").value = "";
        toast("已添加已知主机");
        await loadDetailTab("hosts");
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-settings").addEventListener("click", () => {
      const s = state.settings || {};
      $("set-devicename").value = s.devicename || "";
      $("set-storage-path").value = s.folders_storage_path || "";
      $("set-dlrate").value = s.dlrate ?? -1;
      $("set-ulrate").value = s.ulrate ?? -1;
      $("set-trash-ttl").value = s.sync_trash_ttl ?? 30;
      openModal("modal-settings");
    });

    $("form-settings").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("PATCH", "/api/v2/client/settings", {
          devicename: $("set-devicename").value.trim(),
          folders_storage_path: $("set-storage-path").value.trim(),
          dlrate: Number($("set-dlrate").value),
          ulrate: Number($("set-ulrate").value),
          sync_trash_ttl: Number($("set-trash-ttl").value),
        });
        closeModal("modal-settings");
        toast("节点设置已保存");
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("form-auth").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      state.apiKey = $("auth-apikey").value.trim();
      $("auth-apikey").value = "";
      await refreshAll();
    });
  }

  const LANG_KEY = "rustle_sync_lang";
  const I18N_EN = {
    "+ 添加共享": "+ Add Share",
    "+ 添加第一个共享": "+ Add First Share",
    "0 — 已断开": "0 — Disconnected",
    "0 — 已断开（手动连接目录）": "0 — Disconnected (connect directory manually)",
    "0 — 默认顺序": "0 — Default order",
    "1 — 小文件优先": "1 — Smallest files first",
    "1 — 选择性同步": "1 — Selective sync",
    "1 天": "1 day",
    "1 小时": "1 hour",
    "2 — 全量同步": "2 — Full sync",
    "2 — 大文件优先": "2 — Largest files first",
    "3 — 较旧修改优先": "3 — Oldest modified first",
    "3 天（默认）": "3 days (default)",
    "4 — 最新修改优先": "4 — Newest modified first",
    "7 天": "7 days",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Classic standard share (v2, 33 chars)",
    "A · 标准读写": "A · Standard RW",
    "B · 标准只读": "B · Standard RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU & Disk (last 15 min)",
    "CPU 和磁盘占用曲线": "CPU and disk usage chart",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Encrypted share (v3, default, supports F replica)",
    "D · 加密读写": "D · Encrypted RW",
    "DHT 分布式发现": "DHT discovery",
    "E · 加密只读": "E · Encrypted RO",
    "F · 零知识密文": "F · Ciphertext replica",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — SHA-256 standard share (v4, 53 chars)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "LAN discovery",
    "M 主密钥（用于关联其他设备）": "M master key (for linking devices)",
    "M 密钥（33 字符）": "M key (33 chars)",
    "M · 身份主密钥": "M · Master identity key",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Relay fallback",
    "Tracker 发现": "Tracker discovery",
    "host:port 或 [IPv6]:port": "host:port or [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "One-time share link (RO · expires or invalidates if source changes)",
    "一次性文件发送 / 接收": "One-time File Send / Receive",
    "一次性发送任务已创建": "One-time send job created",
    "上传限速 (KiB/s，0 或 -1 不限)": "Upload limit (KiB/s, 0 or -1 unlimited)",
    "下载": "Download",
    "下载限速 (KiB/s，0 或 -1 不限)": "Download limit (KiB/s, 0 or -1 unlimited)",
    "不可用": "Unavailable",
    "不支持的密钥前缀": "Unsupported key prefix",
    "不限": "Unlimited",
    "仅保留配置与密钥，未挂载本地目录": "Config and keys only; no local directory mounted",
    "从所有关联设备移除": "Remove from My Devices",
    "以连接节点。": "to connect to this node.",
    "任务名称（可选）": "Job name (optional)",
    "传输": "Transfer",
    "传输任务 (": "Transfer Jobs (",
    "传输中": "Transferring",
    "传输优先级": "Transfer priority",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Sync identity and shares across devices using an M master key",
    "使用已知主机": "Use known hosts",
    "使用邀请加入": "Join with invitation",
    "例如 My Sync Identity": "e.g. My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Direct address for receiver (optional, one IP:port per line)",
    "保存": "Save",
    "保存偏好": "Save Preferences",
    "保存设置": "Save Settings",
    "信息": "Info",
    "偏好设置已保存": "Preferences saved",
    "允许非空目录 (force)": "Allow non-empty directory (force)",
    "全局已暂停": "Globally paused",
    "全部": "All",
    "全量": "Full",
    "共享": "Share",
    "共享密钥或链接": "Share key or link",
    "共享模式": "Share mode",
    "共享目录": "Shares",
    "共享详情": "Share Details",
    "关闭": "Close",
    "分享链接": "Share link",
    "分享链接（rslsync:// 或 btsync://）": "Share link (rslsync:// or btsync://)",
    "切换主题": "Toggle theme",
    "切换浅色/深色主题": "Toggle light/dark theme",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Create a new G/H, A/B, or encrypted D/E/F share, or join with an existing key.",
    "创建并添加": "Create & Add",
    "创建新身份 (生成 M 密钥)": "Create new identity (generate M key)",
    "创建高级共享": "Create Advanced Share",
    "删除 24 小时前的日志": "Prune logs >24h",
    "删除/替换时归档": "Archive on delete/replace",
    "刷新": "Refresh",
    "刷新任务": "Refresh Jobs",
    "刷新列表": "Refresh List",
    "刷新状态": "Refresh Status",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Use an empty directory when joining. Leave address blank to discover via LAN or Tracker. Enter the sync address (not Web UI); wrap IPv6 in brackets.",
    "加密副本密钥 (F · 零知识密文)": "Encrypted replica key (F · ciphertext)",
    "原因": "Reason",
    "历史": "History",
    "历史归档": "Archive",
    "发送": "Send",
    "发送文件": "Send Files",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Send the invitation to request access. Provide a reachable TCP sync address if automatic discovery is unavailable.",
    "取消": "Cancel",
    "取消下载": "Deselect",
    "只读": "Read-only",
    "只读密钥 (RO)": "Read-only key (RO)",
    "只读端覆盖本地改动": "Overwrite local changes (RO)",
    "同步中": "Syncing",
    "同步偏好": "Preferences",
    "同步服务运行中": "Sync service running",
    "同步模式：": "Sync mode: ",
    "名称": "Name",
    "启用身份关联": "Enable identity link",
    "告警": "Alert",
    "告警与通知": "Alerts & Notifications",
    "在线": "Online",
    "在线对端": "Online Peers",
    "地址": "Address",
    "复制": "Copy",
    "复制失败，请手动选中复制": "Copy failed; select and copy manually",
    "复制邀请": "Copy Invite",
    "复制链接": "Copy Link",
    "大小": "Size",
    "大小 / 进度": "Size / Progress",
    "完整同步": "Full sync",
    "密钥": "Key",
    "密钥与设置": "Keys & Settings",
    "对端": "Peers",
    "导出日志": "Export Logs",
    "尚未同步": "Not synced yet",
    "尚未配置已知主机": "No known hosts configured",
    "已关联设备": "Linked Devices",
    "已创建或加入的共享": "Created or joined shares",
    "已加入下载": "Selected for download",
    "已发现": "Discovered",
    "已取消选择": "Deselected",
    "已复制到剪贴板": "Copied to clipboard",
    "已完成": "Completed",
    "已开始接收文件": "Started receiving files",
    "已恢复全局同步": "Global sync resumed",
    "已撤销": "Revoked",
    "已断开": "Disconnected",
    "已断开 0": "Disconnected 0",
    "已断开的共享": "Disconnected Shares",
    "已暂停": "Paused",
    "已暂停全局同步": "Global sync paused",
    "已更新设备名称": "Device name updated",
    "已添加已知主机": "Known host added",
    "已知主机": "Known Hosts",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Known hosts (optional, one host:port or [IPv6]:port per line)",
    "已知关联设备地址（可选，每行一个 host:port）": "Known linked device address (optional, one host:port per line)",
    "已移除主机": "Host removed",
    "已移除传输任务": "Transfer job removed",
    "已解除设备关联": "Device unlinked",
    "已过期": "Expired",
    "已连接": "Connected",
    "带宽限制": "Rate Limits",
    "开始接收文件": "Receive Files",
    "归档保留 30 天": "Archive 30 days",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Archive retention days (sync_trash_ttl, 0 disables)",
    "归档时间": "Archived at",
    "归档自动清理已关闭": "Archive auto-prune disabled",
    "当前密钥 (": "Current key (",
    "当前管理接口启用了访问保护，请输入": "This management interface requires authentication; enter",
    "待发送的文件或目录绝对路径（每行一个）": "Absolute paths of files or directories to send (one per line)",
    "待审批": "Pending",
    "待审批请求": "Pending Requests",
    "恢复": "Restore",
    "恢复全局同步": "Resume Sync",
    "成员权限": "Members",
    "所有者": "Owner",
    "我的设备": "My Devices",
    "我的设备（M 密钥身份关联）": "My Devices (M-key identity link)",
    "所有者的 TCP 同步地址（可选）": "Owner TCP sync address (optional)",
    "批准为只读": "Approve RO",
    "批准为读写": "Approve RW",
    "拒绝申请": "Deny",
    "接收": "Receive",
    "接收关联设备新共享的默认模式": "Default mode for new shares from linked devices",
    "接收文件": "Receive Files",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Destination directory (blank uses default; duplicates auto-numbered)",
    "提供数据": "Serving",
    "搜索": "Search",
    "搜索中": "Searching",
    "搜索文件或目录…": "Search files or folders…",
    "搜索首选项": "Filter preferences",
    "撤销访问": "Revoke",
    "操作": "Actions",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Supports standard (A/B, SHA-256 G/H), encrypted (D/E/F), and master identity (M) shares",
    "改为只读": "Set RO",
    "改为读写": "Set RW",
    "改名": "Rename",
    "无匹配历史": "No matching history",
    "无匹配首选项": "No matching preferences",
    "无当前告警": "No active alerts",
    "无效": "Invalid",
    "无未读通知": "No unread notifications",
    "文件": "Files",
    "文件发送": "Send Files",
    "断开": "Disconnect",
    "断开共享": "Disconnect Share",
    "新共享默认模式": "Default mode for new shares",
    "新建共享": "Create Share",
    "显示 .rsls 占位符（仅影响占位文件）": "Show .rsls placeholders (placeholder files only)",
    "显示名称（可选）": "Display name (optional)",
    "暂停": "Pause",
    "暂停同步": "Pause Sync",
    "暂停此共享": "Pause this share",
    "暂无一次性文件传输任务": "No one-time transfer jobs",
    "暂无已关联设备记录": "No linked devices yet",
    "暂无已批准的成员": "No approved members",
    "暂无已知对端记录": "No known peers yet",
    "暂无已索引文件": "No indexed files",
    "暂无归档版本": "No archived versions",
    "暂无待审批请求": "No pending requests",
    "最近活跃": "Last seen",
    "有效期": "Expiration",
    "本地目录": "Local directory",
    "本地目录绝对路径": "Absolute local directory path",
    "未命名设备": "Unnamed device",
    "未知设备": "Unknown device",
    "标为已读": "Mark read",
    "永不过期": "Never expires",
    "没有匹配的共享目录": "No matching shares",
    "活跃共享": "Active Shares",
    "浏览器链接": "Browser link",
    "浏览器分享链接": "Browser share link",
    "添加主机": "Add Host",
    "添加共享目录": "Add Share",
    "点击复制节点 Peer ID": "Click to copy Peer ID",
    "状态": "Status",
    "状态与诊断": "Diagnostics",
    "生成一次性发送链接": "Create one-time send link",
    "生成只读链接": "Create RO link",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Generate an expiring one-time read-only link with verified delivery",
    "生成读写链接": "Create RW link",
    "生成邀请": "Create Invite",
    "申请加入": "Request Join",
    "申请已拒绝": "Denied",
    "留空则使用目录名": "Leave blank to use directory name",
    "留空自动使用文件名": "Leave blank to use file name",
    "监听与网络": "Listener & Network",
    "目录": "Directory",
    "确认告警": "Acknowledge",
    "磁盘读写速率曲线": "Disk I/O chart",
    "离线": "Offline",
    "移除": "Remove",
    "符号链接": "Symlink",
    "等待提交": "Waiting",
    "筛选": "Filter",
    "筛选名称、路径或类型…": "Filter name, path, or type…",
    "管理": "Manage",
    "类型": "Type",
    "粘贴 M 开头的 33 字符主密钥": "Paste 33-char M master key",
    "粘贴共享密钥或文件夹链接": "Paste share key or folder link",
    "粘贴发送方生成的 rslsync://... 链接": "Paste sender's rslsync://... link",
    "系统": "System",
    "级别": "Level",
    "节点": "Node",
    "节点概览": "Node overview",
    "节点设置": "Node Settings",
    "节点设置已保存": "Node settings saved",
    "角色": "Role",
    "解析预览": "Preview",
    "解除关联": "Unlink",
    "警告": "Warning",
    "设备": "Device",
    "设备 ID": "Device ID",
    "设备名称": "Device name",
    "设置": "Settings",
    "请先粘贴分享链接": "Paste a share link first",
    "请粘贴共享密钥或链接": "Paste a share key or link",
    "请粘贴分享链接": "Paste a share link",
    "请输入 M 密钥": "Enter an M key",
    "请输入合法的 [IPv6]:port": "Enter a valid [IPv6]:port",
    "请输入合法的 host:port": "Enter a valid host:port",
    "请输入至少一个文件或目录路径": "Enter at least one file or directory path",
    "读写": "Read/Write",
    "路径": "Path",
    "身份主共享已启用": "Master identity share enabled",
    "身份名称": "Identity name",
    "身份名称与状态": "Identity name and status",
    "输入 M 密钥关联设备": "Link device with M key",
    "运行中": "Running",
    "还没有共享目录": "No shares yet",
    "还没有采样数据": "No samples yet",
    "还没有高级共享": "No advanced shares yet",
    "连接": "Connect",
    "连接目录": "Connect directory",
    "进度": "Progress",
    "选择性": "Selective",
    "选择性同步": "Selective sync",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "Enabling selective sync keeps downloaded files; disabling it downloads all available files.",
    "通过密钥或链接加入": "Join with key or link",
    "采样中": "Sampling",
    "重扫": "Rescan",
    "重置": "Reset",
    "重置会话统计": "Reset Session Stats",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Invitations only request access. Members can sync after owner approval.",
    "邀请链接": "Invite link",
    "链接有效期 (TTL)": "Link TTL",
    "链接附带的直连地址（可选，每行一个 host:port）": "Direct address embedded in link (optional, one host:port per line)",
    "错误": "Error",
    "需要 API Key 认证": "API Key Required",
    "需要认证": "Auth required",
    "隧道压缩: 关闭": "Compression: Off",
    "额外已知发送端地址（可选，每行一个 host:port）": "Extra known sender address (optional, one host:port per line)",
    "高级共享": "Advanced Shares",
    "高级共享列表": "Advanced shares list",
    "高级首选项": "Advanced Preferences",
    "默认同步模式已保存": "Default sync mode saved",
    "默认存储目录": "Default storage directory",
    "默认模式": "Default mode",
    "(已断开)": "(Disconnected)",
    "(未挂载本地目录)": "(No local directory)",
    "(正在同步身份…)": "(Syncing identity…)",
    " (本机)": " (this device)",
  };

  const I18N_EN_PATTERNS = [
    [/^已断开 (\d+)$/, "Disconnected $1"],
    [/^归档保留 (\d+) 天$/, "Archive $1 days"],
    [/^在线对端: (\d+)$/, "Online peers: $1"],
    [/^最近同步: 尚未同步$/, "Last synced: not yet"],
    [/^最近同步: (.+)$/, "Last synced: $1"],
    [/^流压缩: 开启$/, "Compression: On"],
    [/^流压缩: 关闭$/, "Compression: Off"],
    [/流压缩: 开启/g, "Compression: On"],
    [/流压缩: 关闭/g, "Compression: Off"],
    [/\((\d+) 节点\)/g, "($1 nodes)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 nodes)"],
    [/^映射 :(\d+)/, "Mapped :$1"],
    [/^错误: (.+)$/, "Error: $1"],
    [/^加载失败: (.+)$/, "Load failed: $1"],
    [/^加载文件传输任务失败: (.+)$/, "Failed to load transfer jobs: $1"],
    [/^加载设备关联状态失败: (.+)$/, "Failed to load linked devices: $1"],
    [/^读取对端失败: (.+)$/, "Failed to load peers: $1"],
    [/^读取详情失败: (.+)$/, "Failed to load details: $1"],
    [/^解析失败: (.+)$/, "Parse failed: $1"],
    [/^默认接收目录: (.+)$/, "Default receive directory: $1"],
    [/^已恢复: (.+)$/, "Restored: $1"],
    [/^已暂停: (.+)$/, "Paused: $1"],
    [/^已触发重扫: (.+)$/, "Rescan started: $1"],
    [/^已连接目录: (.+)$/, "Connected directory: $1"],
    [/^已添加共享: (.+)$/, "Added share: $1"],
    [/^已断开共享: (.+)$/, "Disconnected share: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Removed from linked devices: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "$1 key must be $2 chars (got $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Session start: $1; completed tunnels: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (blue): $1; Disk used (green): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Disk read (blue): $1; Write (orange): $2"],
    [/^已确认 · /, "Acknowledged · "],
    [/^告警 · /, "Alert · "],
  ];

  const I18N_ZH_TW = {
    "+ 添加共享": "+ 新增共用項目",
    "+ 添加第一个共享": "+ 新增第一個共用項目",
    "0 — 已断开": "0 — 已中斷連線",
    "0 — 已断开（手动连接目录）": "0 — 已中斷連線（手動連接資料夾）",
    "0 — 默认顺序": "0 — 預設順序",
    "1 — 小文件优先": "1 — 較小檔案優先",
    "1 — 选择性同步": "1 — 選擇性同步",
    "1 天": "1 天",
    "1 小时": "1 小時",
    "2 — 全量同步": "2 — 完整同步",
    "2 — 大文件优先": "2 — 較大檔案優先",
    "3 — 较旧修改优先": "3 — 較早修改優先",
    "3 天（默认）": "3 天（預設）",
    "4 — 最新修改优先": "4 — 最近修改優先",
    "7 天": "7 天",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — 經典標準共用項目（v2，33 個字元）",
    "A · 标准读写": "A · 標準讀寫",
    "B · 标准只读": "B · 標準唯讀",
    "CPU 与磁盘（最近 15 分钟）": "CPU 與磁碟（最近 15 分鐘）",
    "CPU 和磁盘占用曲线": "CPU 與磁碟使用量圖表",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — 加密共用項目（v3，預設，支援 F 密文複本）",
    "D · 加密读写": "D · 加密讀寫",
    "DHT 分布式发现": "DHT 分散式探索",
    "E · 加密只读": "E · 加密唯讀",
    "F · 零知识密文": "F · 零知識密文複本",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — SHA-256 標準共用項目（v4，53 個字元）",
    "G · SHA-256 读写": "G · SHA-256 讀寫",
    "H · SHA-256 只读": "H · SHA-256 唯讀",
    "LAN 局域网发现": "LAN 區域網路探索",
    "M 主密钥（用于关联其他设备）": "M 主金鑰（用於連結其他裝置）",
    "M 密钥（33 字符）": "M 金鑰（33 個字元）",
    "M · 身份主密钥": "M · 身分主金鑰",
    "Relay 中继": "Relay 中繼",
    "Relay 中继回退": "Relay 中繼備援",
    "Tracker 发现": "Tracker 探索",
    "host:port 或 [IPv6]:port": "host:port 或 [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "一次性分享連結（唯讀金鑰 · 到期或來源檔案變更時自動失效）",
    "一次性文件发送 / 接收": "一次性檔案傳送 / 接收",
    "一次性发送任务已创建": "一次性傳送工作已建立",
    "上传限速 (KiB/s，0 或 -1 不限)": "上傳速率上限 (KiB/s，0 或 -1 表示無限制)",
    "下载": "下載",
    "下载限速 (KiB/s，0 或 -1 不限)": "下載速率上限 (KiB/s，0 或 -1 表示無限制)",
    "不可用": "無法使用",
    "不支持的密钥前缀": "不支援的金鑰前置字元",
    "不限": "無限制",
    "仅保留配置与密钥，未挂载本地目录": "僅保留設定與金鑰，未掛載本機資料夾",
    "从所有关联设备移除": "從我的裝置移除",
    "以连接节点。": "以連接至此節點。",
    "任务名称（可选）": "工作名稱（選填）",
    "传输": "傳輸",
    "传输任务 (": "傳輸工作 (",
    "传输中": "傳輸中",
    "传输优先级": "傳輸優先順序",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "使用 M 主金鑰在多台裝置之間同步身分與共用資料夾",
    "使用已知主机": "使用已知主機",
    "使用邀请加入": "使用邀請加入",
    "例如 My Sync Identity": "例如 My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "供接收端直接連線的位址（選填，每行一個 IP:連接埠）",
    "保存": "儲存",
    "保存偏好": "儲存偏好設定",
    "保存设置": "儲存設定",
    "信息": "資訊",
    "偏好设置已保存": "偏好設定已儲存",
    "允许非空目录 (force)": "允許非空白資料夾 (force)",
    "全局已暂停": "全域已暫停",
    "全部": "全部",
    "全量": "完整",
    "共享": "共用",
    "共享密钥或链接": "共用金鑰或連結",
    "共享模式": "共用模式",
    "共享目录": "共用資料夾",
    "共享详情": "共用詳細資料",
    "关闭": "關閉",
    "分享链接": "分享連結",
    "分享链接（rslsync:// 或 btsync://）": "分享連結（rslsync:// 或 btsync://）",
    "切换主题": "切換主題",
    "切换浅色/深色主题": "切換淺色/深色主題",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "建立新的 G/H、A/B 或加密 D/E/F 共用項目，或使用現有金鑰加入同步。",
    "创建并添加": "建立並新增",
    "创建新身份 (生成 M 密钥)": "建立新身分 (產生 M 金鑰)",
    "创建高级共享": "建立進階共用項目",
    "删除 24 小时前的日志": "刪除 24 小時前的記錄",
    "删除/替换时归档": "刪除/取代時封存",
    "刷新": "重新整理",
    "刷新任务": "重新整理工作",
    "刷新列表": "重新整理清單",
    "刷新状态": "重新整理狀態",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "加入時請使用空白資料夾。位址留空時，透過區域網路或已設定的 Tracker 尋找擁有者。手動填寫時請使用同步位址，而非 Web UI 位址；IPv6 位址請加方括號。",
    "加密副本密钥 (F · 零知识密文)": "加密複本金鑰 (F · 零知識密文)",
    "原因": "原因",
    "历史": "歷史記錄",
    "历史归档": "封存記錄",
    "发送": "傳送",
    "发送文件": "傳送檔案",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "傳送邀請即可申請加入。若無法自動探索，可另外提供成員可存取的 TCP 同步位址。",
    "取消": "取消",
    "取消下载": "取消選取",
    "只读": "唯讀",
    "只读密钥 (RO)": "唯讀金鑰 (RO)",
    "只读端覆盖本地改动": "覆寫本機變更（唯讀）",
    "同步中": "同步中",
    "同步偏好": "偏好設定",
    "同步服务运行中": "同步服務執行中",
    "同步模式：": "同步模式：",
    "名称": "名稱",
    "启用身份关联": "啟用身分連結",
    "告警": "警示",
    "告警与通知": "警示與通知",
    "在线": "線上",
    "在线对端": "線上對等節點",
    "地址": "位址",
    "复制": "複製",
    "复制失败，请手动选中复制": "複製失敗，請手動選取後複製",
    "复制邀请": "複製邀請",
    "复制链接": "複製連結",
    "大小": "大小",
    "大小 / 进度": "大小 / 進度",
    "完整同步": "完整同步",
    "密钥": "金鑰",
    "密钥与设置": "金鑰與設定",
    "对端": "對等節點",
    "导出日志": "匯出記錄檔",
    "尚未同步": "尚未同步",
    "尚未配置已知主机": "尚未設定已知主機",
    "已关联设备": "已連結裝置",
    "已创建或加入的共享": "已建立或加入的共用項目",
    "已加入下载": "已選取下載",
    "已发现": "已探索到",
    "已取消选择": "已取消選取",
    "已复制到剪贴板": "已複製到剪貼簿",
    "已完成": "已完成",
    "已开始接收文件": "已開始接收檔案",
    "已恢复全局同步": "已繼續全域同步",
    "已撤销": "已撤銷",
    "已断开": "已中斷連線",
    "已断开 0": "已中斷連線 0",
    "已断开的共享": "已中斷連線的共用項目",
    "已暂停": "已暫停",
    "已暂停全局同步": "已暫停全域同步",
    "已更新设备名称": "裝置名稱已更新",
    "已添加已知主机": "已新增已知主機",
    "已知主机": "已知主機",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "已知主機（選填，每行一個 host:port 或 [IPv6]:port）",
    "已知关联设备地址（可选，每行一个 host:port）": "已知已連結裝置位址（選填，每行一個 host:port）",
    "已移除主机": "已移除主機",
    "已移除传输任务": "已移除傳輸工作",
    "已解除设备关联": "已解除裝置連結",
    "已过期": "已到期",
    "已连接": "已連線",
    "带宽限制": "速率限制",
    "开始接收文件": "接收檔案",
    "归档保留 30 天": "封存保留 30 天",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "封存保留天數 (sync_trash_ttl，0 表示停用自動清除)",
    "归档时间": "封存時間",
    "归档自动清理已关闭": "封存自動清除已停用",
    "当前密钥 (": "目前金鑰 (",
    "当前管理接口启用了访问保护，请输入": "目前管理介面已啟用存取保護，請輸入",
    "待发送的文件或目录绝对路径（每行一个）": "待傳送的檔案或資料夾絕對路徑（每行一個）",
    "待审批": "待核准",
    "待审批请求": "待核准要求",
    "恢复": "還原",
    "恢复全局同步": "繼續同步",
    "成员权限": "成員",
    "所有者": "擁有者",
    "我的设备": "我的裝置",
    "我的设备（M 密钥身份关联）": "我的裝置（M 金鑰身分連結）",
    "所有者的 TCP 同步地址（可选）": "擁有者的 TCP 同步位址（選填）",
    "批准为只读": "核准為唯讀",
    "批准为读写": "核准為讀寫",
    "拒绝申请": "拒絕申請",
    "接收": "接收",
    "接收关联设备新共享的默认模式": "接收已連結裝置新共用項目的預設模式",
    "接收文件": "接收檔案",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "接收目標資料夾（留空使用預設接收資料夾，同名檔案自動編號以避免覆寫）",
    "提供数据": "提供資料中",
    "搜索": "搜尋",
    "搜索中": "搜尋中",
    "搜索文件或目录…": "搜尋檔案或資料夾…",
    "搜索首选项": "篩選偏好設定",
    "撤销访问": "撤銷存取",
    "操作": "操作",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "支援標準共用項目（A/B、SHA-256 G/H）、端到端加密共用項目（D/E/F）及身分主金鑰（M）",
    "改为只读": "設為唯讀",
    "改为读写": "設為讀寫",
    "改名": "重新命名",
    "无匹配历史": "無相符的歷史記錄",
    "无匹配首选项": "無相符的偏好設定",
    "无当前告警": "目前無警示",
    "无效": "無效",
    "无未读通知": "無未讀通知",
    "文件": "檔案",
    "文件发送": "傳送檔案",
    "断开": "中斷連線",
    "断开共享": "中斷共用連線",
    "新共享默认模式": "新共用項目的預設模式",
    "新建共享": "建立共用項目",
    "显示 .rsls 占位符（仅影响占位文件）": "顯示 .rsls 預留位置檔案（僅影響預留位置檔案）",
    "显示名称（可选）": "顯示名稱（選填）",
    "暂停": "暫停",
    "暂停同步": "暫停同步",
    "暂停此共享": "暫停此共用項目",
    "暂无一次性文件传输任务": "尚無一次性檔案傳輸工作",
    "暂无已关联设备记录": "尚無已連結裝置記錄",
    "暂无已批准的成员": "尚無已核准的成員",
    "暂无已知对端记录": "尚無已知對等節點記錄",
    "暂无已索引文件": "尚無已建立索引的檔案",
    "暂无归档版本": "尚無封存版本",
    "暂无待审批请求": "尚無待核准要求",
    "最近活跃": "上次出現",
    "有效期": "有效期限",
    "本地目录": "本機資料夾",
    "本地目录绝对路径": "本機資料夾絕對路徑",
    "未命名设备": "未命名裝置",
    "未知设备": "未知裝置",
    "标为已读": "標示為已讀",
    "永不过期": "永不到期",
    "没有匹配的共享目录": "無相符的共用資料夾",
    "活跃共享": "作用中的共用項目",
    "浏览器链接": "瀏覽器連結",
    "浏览器分享链接": "瀏覽器分享連結",
    "添加主机": "新增主機",
    "添加共享目录": "新增共用項目",
    "点击复制节点 Peer ID": "點選以複製節點 Peer ID",
    "状态": "狀態",
    "状态与诊断": "診斷",
    "生成一次性发送链接": "產生一次性傳送連結",
    "生成只读链接": "產生唯讀連結",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "產生具有效期限的一次性唯讀連結，接收完成後自動驗證並安全寫入磁碟",
    "生成读写链接": "產生讀寫連結",
    "生成邀请": "產生邀請",
    "申请加入": "申請加入",
    "申请已拒绝": "申請已拒絕",
    "留空则使用目录名": "留空則使用資料夾名稱",
    "留空自动使用文件名": "留空則自動使用檔案名稱",
    "监听与网络": "監聽與網路",
    "目录": "資料夾",
    "确认告警": "確認警示",
    "磁盘读写速率曲线": "磁碟 I/O 圖表",
    "离线": "離線",
    "移除": "移除",
    "符号链接": "符號連結",
    "等待提交": "等待送出",
    "筛选": "篩選",
    "筛选名称、路径或类型…": "篩選名稱、路徑或類型…",
    "管理": "管理",
    "类型": "類型",
    "粘贴 M 开头的 33 字符主密钥": "貼上以 M 開頭的 33 個字元主金鑰",
    "粘贴共享密钥或文件夹链接": "貼上共用金鑰或資料夾連結",
    "粘贴发送方生成的 rslsync://... 链接": "貼上傳送方產生的 rslsync://... 連結",
    "系统": "系統",
    "级别": "等級",
    "节点": "節點",
    "节点概览": "節點總覽",
    "节点设置": "節點設定",
    "节点设置已保存": "節點設定已儲存",
    "角色": "角色",
    "解析预览": "解析預覽",
    "解除关联": "解除連結",
    "警告": "警告",
    "设备": "裝置",
    "设备 ID": "裝置 ID",
    "设备名称": "裝置名稱",
    "设置": "設定",
    "请先粘贴分享链接": "請先貼上分享連結",
    "请粘贴共享密钥或链接": "請貼上共用金鑰或連結",
    "请粘贴分享链接": "請貼上分享連結",
    "请输入 M 密钥": "請輸入 M 金鑰",
    "请输入合法的 [IPv6]:port": "請輸入有效的 [IPv6]:port",
    "请输入合法的 host:port": "請輸入有效的 host:port",
    "请输入至少一个文件或目录路径": "請輸入至少一個檔案或資料夾路徑",
    "读写": "讀寫",
    "路径": "路徑",
    "身份主共享已启用": "身分主共用項目已啟用",
    "身份名称": "身分名稱",
    "身份名称与状态": "身分名稱與狀態",
    "输入 M 密钥关联设备": "輸入 M 金鑰以連結裝置",
    "运行中": "執行中",
    "还没有共享目录": "尚無共用資料夾",
    "还没有采样数据": "尚無取樣資料",
    "还没有高级共享": "尚無進階共用項目",
    "连接": "連接",
    "连接目录": "連接資料夾",
    "进度": "進度",
    "选择性": "選擇性",
    "选择性同步": "選擇性同步",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "啟用選擇性同步會保留已下載的檔案；停用後將下載所有可用檔案。",
    "通过密钥或链接加入": "透過金鑰或連結加入",
    "采样中": "取樣中",
    "重扫": "重新掃描",
    "重置": "重設",
    "重置会话统计": "重設工作階段統計",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "邀請僅供申請存取。擁有者核准後，成員才能同步檔案。",
    "邀请链接": "邀請連結",
    "链接有效期 (TTL)": "連結有效期限 (TTL)",
    "链接附带的直连地址（可选，每行一个 host:port）": "連結內含的直接連線位址（選填，每行一個 host:port）",
    "错误": "錯誤",
    "需要 API Key 认证": "需要 API Key 驗證",
    "需要认证": "需要驗證",
    "隧道压缩: 关闭": "通道壓縮: 關閉",
    "额外已知发送端地址（可选，每行一个 host:port）": "額外已知傳送端位址（選填，每行一個 host:port）",
    "高级共享": "進階共用項目",
    "高级共享列表": "進階共用項目清單",
    "高级首选项": "進階偏好設定",
    "默认同步模式已保存": "預設同步模式已儲存",
    "默认存储目录": "預設儲存資料夾",
    "默认模式": "預設模式",
    "(已断开)": "(已中斷連線)",
    "(未挂载本地目录)": "(未掛載本機資料夾)",
    "(正在同步身份…)": "(正在同步身分…)",
    " (本机)": " (本裝置)",
  };

  const I18N_ZH_TW_PATTERNS = [
    [/^已断开 (\d+)$/, "已中斷連線 $1"],
    [/^归档保留 (\d+) 天$/, "封存保留 $1 天"],
    [/^在线对端: (\d+)$/, "線上對等節點: $1"],
    [/^最近同步: 尚未同步$/, "最近同步: 尚未同步"],
    [/^最近同步: (.+)$/, "最近同步: $1"],
    [/^流压缩: 开启$/, "壓縮: 開啟"],
    [/^流压缩: 关闭$/, "壓縮: 關閉"],
    [/流压缩: 开启/g, "壓縮: 開啟"],
    [/流压缩: 关闭/g, "壓縮: 關閉"],
    [/\((\d+) 节点\)/g, "($1 個節點)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 個節點)"],
    [/^映射 :(\d+)/, "已對應 :$1"],
    [/^错误: (.+)$/, "錯誤: $1"],
    [/^加载失败: (.+)$/, "載入失敗: $1"],
    [/^加载文件传输任务失败: (.+)$/, "載入傳輸工作失敗: $1"],
    [/^加载设备关联状态失败: (.+)$/, "載入已連結裝置狀態失敗: $1"],
    [/^读取对端失败: (.+)$/, "讀取對等節點失敗: $1"],
    [/^读取详情失败: (.+)$/, "讀取詳細資料失敗: $1"],
    [/^解析失败: (.+)$/, "解析失敗: $1"],
    [/^默认接收目录: (.+)$/, "預設接收資料夾: $1"],
    [/^已恢复: (.+)$/, "已還原: $1"],
    [/^已暂停: (.+)$/, "已暫停: $1"],
    [/^已触发重扫: (.+)$/, "已開始重新掃描: $1"],
    [/^已连接目录: (.+)$/, "已連接資料夾: $1"],
    [/^已添加共享: (.+)$/, "已新增共用項目: $1"],
    [/^已断开共享: (.+)$/, "已中斷共用連線: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "已從已連結裝置的同步清單移除：$1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "$1 金鑰應為 $2 個字元（目前 $3）"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "工作階段統計起點：$1；已結束的同步通道：$2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU（藍色）：$1；磁碟使用量（綠色）：$2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "磁碟讀取（藍色）：$1；寫入（橘色）：$2"],
    [/^已确认 · /, "已確認 · "],
    [/^告警 · /, "警示 · "],
  ];

  const I18N_ES = {
    "+ 添加共享": "+ Agregar recurso compartido",
    "+ 添加第一个共享": "+ Agregar el primer recurso compartido",
    "0 — 已断开": "0 — Desconectado",
    "0 — 已断开（手动连接目录）": "0 — Desconectado (conectar la carpeta manualmente)",
    "0 — 默认顺序": "0 — Orden predeterminado",
    "1 — 小文件优先": "1 — Archivos más pequeños primero",
    "1 — 选择性同步": "1 — Sincronización selectiva",
    "1 天": "1 día",
    "1 小时": "1 hora",
    "2 — 全量同步": "2 — Sincronización completa",
    "2 — 大文件优先": "2 — Archivos más grandes primero",
    "3 — 较旧修改优先": "3 — Modificados más antiguos primero",
    "3 天（默认）": "3 días (predeterminado)",
    "4 — 最新修改优先": "4 — Modificados más recientes primero",
    "7 天": "7 días",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Recurso compartido estándar clásico (v2, 33 caracteres)",
    "A · 标准读写": "A · Estándar RW",
    "B · 标准只读": "B · Estándar RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU y disco (últimos 15 min)",
    "CPU 和磁盘占用曲线": "Gráfico de uso de CPU y disco",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Recurso compartido cifrado (v3, predeterminado, admite réplica F)",
    "D · 加密读写": "D · Cifrado RW",
    "DHT 分布式发现": "Descubrimiento DHT",
    "E · 加密只读": "E · Cifrado RO",
    "F · 零知识密文": "F · Réplica de texto cifrado",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — Recurso compartido estándar SHA-256 (v4, 53 caracteres)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "Descubrimiento LAN",
    "M 主密钥（用于关联其他设备）": "Clave maestra M (para vincular dispositivos)",
    "M 密钥（33 字符）": "Clave M (33 caracteres)",
    "M · 身份主密钥": "M · Clave maestra de identidad",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Relay de respaldo",
    "Tracker 发现": "Descubrimiento por Tracker",
    "host:port 或 [IPv6]:port": "host:port o [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "Enlace de uso único (RO · caduca o se invalida si cambia el origen)",
    "一次性文件发送 / 接收": "Envío / recepción de archivos de uso único",
    "一次性发送任务已创建": "Tarea de envío de uso único creada",
    "上传限速 (KiB/s，0 或 -1 不限)": "Límite de subida (KiB/s, 0 o -1 sin límite)",
    "下载": "Descargar",
    "下载限速 (KiB/s，0 或 -1 不限)": "Límite de descarga (KiB/s, 0 o -1 sin límite)",
    "不可用": "No disponible",
    "不支持的密钥前缀": "Prefijo de clave no compatible",
    "不限": "Sin límite",
    "仅保留配置与密钥，未挂载本地目录": "Solo configuración y claves; sin carpeta local montada",
    "从所有关联设备移除": "Eliminar de Mis dispositivos",
    "以连接节点。": "para conectarse a este nodo.",
    "任务名称（可选）": "Nombre de la tarea (opcional)",
    "传输": "Transferencia",
    "传输任务 (": "Tareas de transferencia (",
    "传输中": "Transfiriendo",
    "传输优先级": "Prioridad de transferencia",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Sincroniza la identidad y los recursos compartidos entre dispositivos con una clave maestra M",
    "使用已知主机": "Usar hosts conocidos",
    "使用邀请加入": "Unirse con invitación",
    "例如 My Sync Identity": "p. ej. My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Dirección directa para el destinatario (opcional, una IP:port por línea)",
    "保存": "Guardar",
    "保存偏好": "Guardar preferencias",
    "保存设置": "Guardar ajustes",
    "信息": "Información",
    "偏好设置已保存": "Preferencias guardadas",
    "允许非空目录 (force)": "Permitir carpeta no vacía (force)",
    "全局已暂停": "Pausado globalmente",
    "全部": "Todo",
    "全量": "Completa",
    "共享": "Recurso compartido",
    "共享密钥或链接": "Clave o enlace del recurso compartido",
    "共享模式": "Modo del recurso compartido",
    "共享目录": "Recursos compartidos",
    "共享详情": "Detalles del recurso compartido",
    "关闭": "Cerrar",
    "分享链接": "Enlace para compartir",
    "分享链接（rslsync:// 或 btsync://）": "Enlace para compartir (rslsync:// o btsync://)",
    "切换主题": "Cambiar tema",
    "切换浅色/深色主题": "Cambiar tema claro/oscuro",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Crea un nuevo recurso compartido G/H, A/B o cifrado D/E/F, o únete con una clave existente.",
    "创建并添加": "Crear y agregar",
    "创建新身份 (生成 M 密钥)": "Crear una nueva identidad (generar clave M)",
    "创建高级共享": "Crear recurso compartido avanzado",
    "删除 24 小时前的日志": "Eliminar registros >24 h",
    "删除/替换时归档": "Archivar al eliminar/reemplazar",
    "刷新": "Actualizar",
    "刷新任务": "Actualizar tareas",
    "刷新列表": "Actualizar lista",
    "刷新状态": "Actualizar estado",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Usa una carpeta vacía al unirte. Deja la dirección en blanco para descubrirla por LAN o Tracker. Ingresa la dirección de sincronización (no la de la Web UI); pon la dirección IPv6 entre corchetes.",
    "加密副本密钥 (F · 零知识密文)": "Clave de réplica cifrada (F · texto cifrado)",
    "原因": "Motivo",
    "历史": "Historial",
    "历史归档": "Archivo",
    "发送": "Enviar",
    "发送文件": "Enviar archivos",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Envía la invitación para solicitar acceso. Proporciona una dirección de sincronización TCP accesible si el descubrimiento automático no está disponible.",
    "取消": "Cancelar",
    "取消下载": "Deseleccionar",
    "只读": "Solo lectura",
    "只读密钥 (RO)": "Clave de solo lectura (RO)",
    "只读端覆盖本地改动": "Sobrescribir cambios locales (RO)",
    "同步中": "Sincronizando",
    "同步偏好": "Preferencias",
    "同步服务运行中": "Servicio de sincronización en ejecución",
    "同步模式：": "Modo de sincronización: ",
    "名称": "Nombre",
    "启用身份关联": "Activar vinculación de identidad",
    "告警": "Alerta",
    "告警与通知": "Alertas y notificaciones",
    "在线": "En línea",
    "在线对端": "Pares en línea",
    "地址": "Dirección",
    "复制": "Copiar",
    "复制失败，请手动选中复制": "Error al copiar; selecciona y copia manualmente",
    "复制邀请": "Copiar invitación",
    "复制链接": "Copiar enlace",
    "大小": "Tamaño",
    "大小 / 进度": "Tamaño / Progreso",
    "完整同步": "Sincronización completa",
    "密钥": "Clave",
    "密钥与设置": "Claves y ajustes",
    "对端": "Pares",
    "导出日志": "Exportar registros",
    "尚未同步": "Aún no sincronizado",
    "尚未配置已知主机": "No hay hosts conocidos configurados",
    "已关联设备": "Dispositivos vinculados",
    "已创建或加入的共享": "Recursos compartidos creados o a los que te uniste",
    "已加入下载": "Seleccionado para descargar",
    "已发现": "Descubierto",
    "已取消选择": "Deseleccionado",
    "已复制到剪贴板": "Copiado al portapapeles",
    "已完成": "Completado",
    "已开始接收文件": "Recepción de archivos iniciada",
    "已恢复全局同步": "Sincronización global reanudada",
    "已撤销": "Revocado",
    "已断开": "Desconectado",
    "已断开 0": "Desconectado 0",
    "已断开的共享": "Recursos compartidos desconectados",
    "已暂停": "Pausado",
    "已暂停全局同步": "Sincronización global pausada",
    "已更新设备名称": "Nombre del dispositivo actualizado",
    "已添加已知主机": "Host conocido agregado",
    "已知主机": "Hosts conocidos",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Hosts conocidos (opcional, un host:port o [IPv6]:port por línea)",
    "已知关联设备地址（可选，每行一个 host:port）": "Dirección conocida del dispositivo vinculado (opcional, un host:port por línea)",
    "已移除主机": "Host eliminado",
    "已移除传输任务": "Tarea de transferencia eliminada",
    "已解除设备关联": "Dispositivo desvinculado",
    "已过期": "Caducado",
    "已连接": "Conectado",
    "带宽限制": "Límites de velocidad",
    "开始接收文件": "Recibir archivos",
    "归档保留 30 天": "Conservar en archivo 30 días",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Días de conservación del archivo (sync_trash_ttl, 0 lo desactiva)",
    "归档时间": "Archivado el",
    "归档自动清理已关闭": "Limpieza automática del archivo desactivada",
    "当前密钥 (": "Clave actual (",
    "当前管理接口启用了访问保护，请输入": "Esta interfaz de administración requiere autenticación; ingresa",
    "待发送的文件或目录绝对路径（每行一个）": "Rutas absolutas de los archivos o carpetas a enviar (una por línea)",
    "待审批": "Pendiente",
    "待审批请求": "Solicitudes pendientes",
    "恢复": "Restaurar",
    "恢复全局同步": "Reanudar sincronización",
    "成员权限": "Miembros",
    "所有者": "Propietario",
    "我的设备": "Mis dispositivos",
    "我的设备（M 密钥身份关联）": "Mis dispositivos (vinculación de identidad con clave M)",
    "所有者的 TCP 同步地址（可选）": "Dirección TCP de sincronización del propietario (opcional)",
    "批准为只读": "Aprobar RO",
    "批准为读写": "Aprobar RW",
    "拒绝申请": "Denegar",
    "接收": "Recibir",
    "接收关联设备新共享的默认模式": "Modo predeterminado para nuevos recursos compartidos de dispositivos vinculados",
    "接收文件": "Recibir archivos",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Carpeta de destino (en blanco usa la predeterminada; los duplicados se numeran automáticamente)",
    "提供数据": "Sirviendo",
    "搜索": "Buscar",
    "搜索中": "Buscando",
    "搜索文件或目录…": "Buscar archivos o carpetas…",
    "搜索首选项": "Filtrar preferencias",
    "撤销访问": "Revocar",
    "操作": "Acciones",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Admite recursos compartidos estándar (A/B, SHA-256 G/H), cifrados (D/E/F) y de identidad maestra (M)",
    "改为只读": "Establecer RO",
    "改为读写": "Establecer RW",
    "改名": "Renombrar",
    "无匹配历史": "Sin historial coincidente",
    "无匹配首选项": "Sin preferencias coincidentes",
    "无当前告警": "Sin alertas activas",
    "无效": "No válido",
    "无未读通知": "Sin notificaciones no leídas",
    "文件": "Archivos",
    "文件发送": "Enviar archivos",
    "断开": "Desconectar",
    "断开共享": "Desconectar recurso compartido",
    "新共享默认模式": "Modo predeterminado para nuevos recursos compartidos",
    "新建共享": "Crear recurso compartido",
    "显示 .rsls 占位符（仅影响占位文件）": "Mostrar marcadores .rsls (solo archivos de marcador de posición)",
    "显示名称（可选）": "Nombre para mostrar (opcional)",
    "暂停": "Pausar",
    "暂停同步": "Pausar sincronización",
    "暂停此共享": "Pausar este recurso compartido",
    "暂无一次性文件传输任务": "Sin tareas de transferencia de uso único",
    "暂无已关联设备记录": "Aún no hay dispositivos vinculados",
    "暂无已批准的成员": "Sin miembros aprobados",
    "暂无已知对端记录": "Aún no hay pares conocidos",
    "暂无已索引文件": "Sin archivos indexados",
    "暂无归档版本": "Sin versiones archivadas",
    "暂无待审批请求": "Sin solicitudes pendientes",
    "最近活跃": "Última vez visto",
    "有效期": "Caducidad",
    "本地目录": "Carpeta local",
    "本地目录绝对路径": "Ruta absoluta de la carpeta local",
    "未命名设备": "Dispositivo sin nombre",
    "未知设备": "Dispositivo desconocido",
    "标为已读": "Marcar como leída",
    "永不过期": "Nunca caduca",
    "没有匹配的共享目录": "Sin recursos compartidos coincidentes",
    "活跃共享": "Recursos compartidos activos",
    "浏览器链接": "Enlace del navegador",
    "浏览器分享链接": "Enlace para compartir en el navegador",
    "添加主机": "Agregar host",
    "添加共享目录": "Agregar recurso compartido",
    "点击复制节点 Peer ID": "Clic para copiar el Peer ID",
    "状态": "Estado",
    "状态与诊断": "Diagnóstico",
    "生成一次性发送链接": "Crear enlace de envío de uso único",
    "生成只读链接": "Crear enlace RO",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Genera un enlace de solo lectura de uso único con caducidad y entrega verificada",
    "生成读写链接": "Crear enlace RW",
    "生成邀请": "Crear invitación",
    "申请加入": "Solicitar unirse",
    "申请已拒绝": "Denegado",
    "留空则使用目录名": "Déjalo en blanco para usar el nombre de la carpeta",
    "留空自动使用文件名": "Déjalo en blanco para usar el nombre del archivo",
    "监听与网络": "Puerto de escucha y red",
    "目录": "Carpeta",
    "确认告警": "Confirmar",
    "磁盘读写速率曲线": "Gráfico de E/S de disco",
    "离线": "Sin conexión",
    "移除": "Eliminar",
    "符号链接": "Enlace simbólico",
    "等待提交": "En espera",
    "筛选": "Filtrar",
    "筛选名称、路径或类型…": "Filtrar por nombre, ruta o tipo…",
    "管理": "Administrar",
    "类型": "Tipo",
    "粘贴 M 开头的 33 字符主密钥": "Pega la clave maestra M de 33 caracteres",
    "粘贴共享密钥或文件夹链接": "Pega la clave del recurso compartido o el enlace de la carpeta",
    "粘贴发送方生成的 rslsync://... 链接": "Pega el enlace rslsync://... del remitente",
    "系统": "Sistema",
    "级别": "Nivel",
    "节点": "Nodo",
    "节点概览": "Resumen del nodo",
    "节点设置": "Ajustes del nodo",
    "节点设置已保存": "Ajustes del nodo guardados",
    "角色": "Rol",
    "解析预览": "Vista previa",
    "解除关联": "Desvincular",
    "警告": "Advertencia",
    "设备": "Dispositivo",
    "设备 ID": "ID del dispositivo",
    "设备名称": "Nombre del dispositivo",
    "设置": "Ajustes",
    "请先粘贴分享链接": "Primero pega un enlace para compartir",
    "请粘贴共享密钥或链接": "Pega una clave o enlace del recurso compartido",
    "请粘贴分享链接": "Pega un enlace para compartir",
    "请输入 M 密钥": "Ingresa una clave M",
    "请输入合法的 [IPv6]:port": "Ingresa un [IPv6]:port válido",
    "请输入合法的 host:port": "Ingresa un host:port válido",
    "请输入至少一个文件或目录路径": "Ingresa al menos una ruta de archivo o carpeta",
    "读写": "Lectura/escritura",
    "路径": "Ruta",
    "身份主共享已启用": "Recurso compartido de identidad maestra activado",
    "身份名称": "Nombre de la identidad",
    "身份名称与状态": "Nombre y estado de la identidad",
    "输入 M 密钥关联设备": "Vincular dispositivo con clave M",
    "运行中": "En ejecución",
    "还没有共享目录": "Aún no hay recursos compartidos",
    "还没有采样数据": "Aún no hay muestras",
    "还没有高级共享": "Aún no hay recursos compartidos avanzados",
    "连接": "Conectar",
    "连接目录": "Conectar carpeta",
    "进度": "Progreso",
    "选择性": "Selectiva",
    "选择性同步": "Sincronización selectiva",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "Activar la sincronización selectiva conserva los archivos descargados; desactivarla descarga todos los archivos disponibles.",
    "通过密钥或链接加入": "Unirse con clave o enlace",
    "采样中": "Muestreando",
    "重扫": "Volver a escanear",
    "重置": "Restablecer",
    "重置会话统计": "Restablecer estadísticas de la sesión",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Las invitaciones solo solicitan acceso. Los miembros pueden sincronizar tras la aprobación del propietario.",
    "邀请链接": "Enlace de invitación",
    "链接有效期 (TTL)": "TTL del enlace",
    "链接附带的直连地址（可选，每行一个 host:port）": "Dirección directa incluida en el enlace (opcional, un host:port por línea)",
    "错误": "Error",
    "需要 API Key 认证": "Se requiere API Key",
    "需要认证": "Autenticación requerida",
    "隧道压缩: 关闭": "Compresión: desactivada",
    "额外已知发送端地址（可选，每行一个 host:port）": "Dirección conocida adicional del remitente (opcional, un host:port por línea)",
    "高级共享": "Recursos compartidos avanzados",
    "高级共享列表": "Lista de recursos compartidos avanzados",
    "高级首选项": "Preferencias avanzadas",
    "默认同步模式已保存": "Modo de sincronización predeterminado guardado",
    "默认存储目录": "Carpeta de almacenamiento predeterminada",
    "默认模式": "Modo predeterminado",
    "(已断开)": "(Desconectado)",
    "(未挂载本地目录)": "(Sin carpeta local)",
    "(正在同步身份…)": "(Sincronizando identidad…)",
    " (本机)": " (este dispositivo)",
  };

  const I18N_ES_PATTERNS = [
    [/^已断开 (\d+)$/, "Desconectado $1"],
    [/^归档保留 (\d+) 天$/, "Conservar en archivo $1 días"],
    [/^在线对端: (\d+)$/, "Pares en línea: $1"],
    [/^最近同步: 尚未同步$/, "Última sincronización: aún no"],
    [/^最近同步: (.+)$/, "Última sincronización: $1"],
    [/^流压缩: 开启$/, "Compresión: activada"],
    [/^流压缩: 关闭$/, "Compresión: desactivada"],
    [/流压缩: 开启/g, "Compresión: activada"],
    [/流压缩: 关闭/g, "Compresión: desactivada"],
    [/\((\d+) 节点\)/g, "($1 nodos)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 nodos)"],
    [/^映射 :(\d+)/, "Mapeado :$1"],
    [/^错误: (.+)$/, "Error: $1"],
    [/^加载失败: (.+)$/, "Error al cargar: $1"],
    [/^加载文件传输任务失败: (.+)$/, "Error al cargar las tareas de transferencia: $1"],
    [/^加载设备关联状态失败: (.+)$/, "Error al cargar los dispositivos vinculados: $1"],
    [/^读取对端失败: (.+)$/, "Error al cargar los pares: $1"],
    [/^读取详情失败: (.+)$/, "Error al cargar los detalles: $1"],
    [/^解析失败: (.+)$/, "Error al analizar: $1"],
    [/^默认接收目录: (.+)$/, "Carpeta de recepción predeterminada: $1"],
    [/^已恢复: (.+)$/, "Restaurado: $1"],
    [/^已暂停: (.+)$/, "Pausado: $1"],
    [/^已触发重扫: (.+)$/, "Nuevo escaneo iniciado: $1"],
    [/^已连接目录: (.+)$/, "Carpeta conectada: $1"],
    [/^已添加共享: (.+)$/, "Recurso compartido agregado: $1"],
    [/^已断开共享: (.+)$/, "Recurso compartido desconectado: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Eliminado de los dispositivos vinculados: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "La clave $1 debe tener $2 caracteres (tiene $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Inicio de sesión: $1; túneles completados: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (azul): $1; Disco usado (verde): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Lectura de disco (azul): $1; Escritura (naranja): $2"],
    [/^已确认 · /, "Confirmada · "],
    [/^告警 · /, "Alerta · "],
  ];

  const I18N_FR = {
    "+ 添加共享": "+ Ajouter un partage",
    "+ 添加第一个共享": "+ Ajouter le premier partage",
    "0 — 已断开": "0 — Déconnecté",
    "0 — 已断开（手动连接目录）": "0 — Déconnecté (connecter le dossier manuellement)",
    "0 — 默认顺序": "0 — Ordre par défaut",
    "1 — 小文件优先": "1 — Plus petits fichiers d'abord",
    "1 — 选择性同步": "1 — Synchronisation sélective",
    "1 天": "1 jour",
    "1 小时": "1 heure",
    "2 — 全量同步": "2 — Synchronisation complète",
    "2 — 大文件优先": "2 — Plus grands fichiers d'abord",
    "3 — 较旧修改优先": "3 — Modifiés les plus anciens d'abord",
    "3 天（默认）": "3 jours (par défaut)",
    "4 — 最新修改优先": "4 — Modifiés les plus récents d'abord",
    "7 天": "7 jours",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Partage standard classique (v2, 33 caractères)",
    "A · 标准读写": "A · Standard RW",
    "B · 标准只读": "B · Standard RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU et disque (15 dernières min)",
    "CPU 和磁盘占用曲线": "Graphique d'utilisation CPU et disque",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Partage chiffré (v3, par défaut, prend en charge la réplique F)",
    "D · 加密读写": "D · Chiffré RW",
    "DHT 分布式发现": "Découverte DHT",
    "E · 加密只读": "E · Chiffré RO",
    "F · 零知识密文": "F · Réplique en texte chiffré",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — Partage standard SHA-256 (v4, 53 caractères)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "Découverte LAN",
    "M 主密钥（用于关联其他设备）": "Clé principale M (pour associer des appareils)",
    "M 密钥（33 字符）": "Clé M (33 caractères)",
    "M · 身份主密钥": "M · Clé d'identité principale",
    "Relay 中继": "Relais",
    "Relay 中继回退": "Repli sur relais",
    "Tracker 发现": "Découverte par Tracker",
    "host:port 或 [IPv6]:port": "host:port ou [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "Lien de partage à usage unique (RO · expire ou s'invalide si la source change)",
    "一次性文件发送 / 接收": "Envoi / réception de fichiers à usage unique",
    "一次性发送任务已创建": "Tâche d'envoi à usage unique créée",
    "上传限速 (KiB/s，0 或 -1 不限)": "Limite d'envoi (KiB/s, 0 ou -1 illimité)",
    "下载": "Télécharger",
    "下载限速 (KiB/s，0 或 -1 不限)": "Limite de téléchargement (KiB/s, 0 ou -1 illimité)",
    "不可用": "Indisponible",
    "不支持的密钥前缀": "Préfixe de clé non pris en charge",
    "不限": "Illimité",
    "仅保留配置与密钥，未挂载本地目录": "Configuration et clés uniquement ; aucun dossier local monté",
    "从所有关联设备移除": "Retirer de Mes appareils",
    "以连接节点。": "pour se connecter à ce nœud.",
    "任务名称（可选）": "Nom de la tâche (facultatif)",
    "传输": "Transfert",
    "传输任务 (": "Tâches de transfert (",
    "传输中": "Transfert en cours",
    "传输优先级": "Priorité de transfert",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Synchroniser l'identité et les partages entre appareils avec une clé principale M",
    "使用已知主机": "Utiliser les hôtes connus",
    "使用邀请加入": "Rejoindre avec une invitation",
    "例如 My Sync Identity": "ex. My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Adresse directe pour le destinataire (facultatif, un IP:port par ligne)",
    "保存": "Enregistrer",
    "保存偏好": "Enregistrer les préférences",
    "保存设置": "Enregistrer les paramètres",
    "信息": "Infos",
    "偏好设置已保存": "Préférences enregistrées",
    "允许非空目录 (force)": "Autoriser un dossier non vide (force)",
    "全局已暂停": "En pause globalement",
    "全部": "Tout",
    "全量": "Complet",
    "共享": "Partage",
    "共享密钥或链接": "Clé ou lien de partage",
    "共享模式": "Mode de partage",
    "共享目录": "Partages",
    "共享详情": "Détails du partage",
    "关闭": "Fermer",
    "分享链接": "Lien de partage",
    "分享链接（rslsync:// 或 btsync://）": "Lien de partage (rslsync:// ou btsync://)",
    "切换主题": "Basculer le thème",
    "切换浅色/深色主题": "Basculer thème clair/sombre",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Créer un nouveau partage G/H, A/B ou chiffré D/E/F, ou rejoindre avec une clé existante.",
    "创建并添加": "Créer et ajouter",
    "创建新身份 (生成 M 密钥)": "Créer une nouvelle identité (générer une clé M)",
    "创建高级共享": "Créer un partage avancé",
    "删除 24 小时前的日志": "Supprimer les journaux >24 h",
    "删除/替换时归档": "Archiver lors de la suppression/du remplacement",
    "刷新": "Actualiser",
    "刷新任务": "Actualiser les tâches",
    "刷新列表": "Actualiser la liste",
    "刷新状态": "Actualiser l'état",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Utilisez un dossier vide pour rejoindre. Laissez l'adresse vide pour découvrir via LAN ou Tracker. Saisissez l'adresse de synchronisation (pas l'interface Web) ; mettez IPv6 entre crochets.",
    "加密副本密钥 (F · 零知识密文)": "Clé de réplique chiffrée (F · texte chiffré)",
    "原因": "Raison",
    "历史": "Historique",
    "历史归档": "Archive",
    "发送": "Envoyer",
    "发送文件": "Envoyer des fichiers",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Envoyez l'invitation pour demander l'accès. Fournissez une adresse de synchronisation TCP accessible si la découverte automatique est indisponible.",
    "取消": "Annuler",
    "取消下载": "Désélectionner",
    "只读": "Lecture seule",
    "只读密钥 (RO)": "Clé en lecture seule (RO)",
    "只读端覆盖本地改动": "Écraser les modifications locales (RO)",
    "同步中": "Synchronisation en cours",
    "同步偏好": "Préférences",
    "同步服务运行中": "Service de synchronisation en cours d'exécution",
    "同步模式：": "Mode de synchronisation : ",
    "名称": "Nom",
    "启用身份关联": "Activer l'association d'identité",
    "告警": "Alerte",
    "告警与通知": "Alertes et notifications",
    "在线": "En ligne",
    "在线对端": "Pairs en ligne",
    "地址": "Adresse",
    "复制": "Copier",
    "复制失败，请手动选中复制": "Échec de la copie ; sélectionnez et copiez manuellement",
    "复制邀请": "Copier l'invitation",
    "复制链接": "Copier le lien",
    "大小": "Taille",
    "大小 / 进度": "Taille / progression",
    "完整同步": "Synchronisation complète",
    "密钥": "Clé",
    "密钥与设置": "Clés et paramètres",
    "对端": "Pairs",
    "导出日志": "Exporter les journaux",
    "尚未同步": "Pas encore synchronisé",
    "尚未配置已知主机": "Aucun hôte connu configuré",
    "已关联设备": "Appareils associés",
    "已创建或加入的共享": "Partages créés ou rejoints",
    "已加入下载": "Sélectionné pour téléchargement",
    "已发现": "Découvert",
    "已取消选择": "Désélectionné",
    "已复制到剪贴板": "Copié dans le presse-papiers",
    "已完成": "Terminé",
    "已开始接收文件": "Réception des fichiers commencée",
    "已恢复全局同步": "Synchronisation globale reprise",
    "已撤销": "Révoqué",
    "已断开": "Déconnecté",
    "已断开 0": "Déconnecté 0",
    "已断开的共享": "Partages déconnectés",
    "已暂停": "En pause",
    "已暂停全局同步": "Synchronisation globale en pause",
    "已更新设备名称": "Nom de l'appareil mis à jour",
    "已添加已知主机": "Hôte connu ajouté",
    "已知主机": "Hôtes connus",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Hôtes connus (facultatif, un host:port ou [IPv6]:port par ligne)",
    "已知关联设备地址（可选，每行一个 host:port）": "Adresse connue de l'appareil associé (facultatif, un host:port par ligne)",
    "已移除主机": "Hôte retiré",
    "已移除传输任务": "Tâche de transfert retirée",
    "已解除设备关联": "Appareil dissocié",
    "已过期": "Expiré",
    "已连接": "Connecté",
    "带宽限制": "Limites de débit",
    "开始接收文件": "Recevoir des fichiers",
    "归档保留 30 天": "Archive 30 jours",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Jours de conservation des archives (sync_trash_ttl, 0 désactive)",
    "归档时间": "Archivé le",
    "归档自动清理已关闭": "Nettoyage automatique des archives désactivé",
    "当前密钥 (": "Clé actuelle (",
    "当前管理接口启用了访问保护，请输入": "Cette interface de gestion nécessite une authentification ; saisissez",
    "待发送的文件或目录绝对路径（每行一个）": "Chemins absolus des fichiers ou dossiers à envoyer (un par ligne)",
    "待审批": "En attente",
    "待审批请求": "Demandes en attente",
    "恢复": "Restaurer",
    "恢复全局同步": "Reprendre la synchronisation",
    "成员权限": "Membres",
    "所有者": "Propriétaire",
    "我的设备": "Mes appareils",
    "我的设备（M 密钥身份关联）": "Mes appareils (association d'identité par clé M)",
    "所有者的 TCP 同步地址（可选）": "Adresse de synchronisation TCP du propriétaire (facultatif)",
    "批准为只读": "Approuver RO",
    "批准为读写": "Approuver RW",
    "拒绝申请": "Refuser",
    "接收": "Recevoir",
    "接收关联设备新共享的默认模式": "Mode par défaut pour les nouveaux partages des appareils associés",
    "接收文件": "Recevoir des fichiers",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Dossier de destination (vide = par défaut ; doublons numérotés automatiquement)",
    "提供数据": "Fourniture de données",
    "搜索": "Rechercher",
    "搜索中": "Recherche en cours",
    "搜索文件或目录…": "Rechercher des fichiers ou dossiers…",
    "搜索首选项": "Filtrer les préférences",
    "撤销访问": "Révoquer",
    "操作": "Actions",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Prend en charge les partages standard (A/B, SHA-256 G/H), chiffrés (D/E/F) et d'identité principale (M)",
    "改为只读": "Définir RO",
    "改为读写": "Définir RW",
    "改名": "Renommer",
    "无匹配历史": "Aucun historique correspondant",
    "无匹配首选项": "Aucune préférence correspondante",
    "无当前告警": "Aucune alerte active",
    "无效": "Invalide",
    "无未读通知": "Aucune notification non lue",
    "文件": "Fichiers",
    "文件发送": "Envoyer des fichiers",
    "断开": "Déconnecter",
    "断开共享": "Déconnecter le partage",
    "新共享默认模式": "Mode par défaut pour les nouveaux partages",
    "新建共享": "Créer un partage",
    "显示 .rsls 占位符（仅影响占位文件）": "Afficher les fichiers fictifs .rsls (uniquement ces fichiers)",
    "显示名称（可选）": "Nom affiché (facultatif)",
    "暂停": "Mettre en pause",
    "暂停同步": "Mettre la synchronisation en pause",
    "暂停此共享": "Mettre ce partage en pause",
    "暂无一次性文件传输任务": "Aucune tâche de transfert à usage unique",
    "暂无已关联设备记录": "Aucun appareil associé pour le moment",
    "暂无已批准的成员": "Aucun membre approuvé",
    "暂无已知对端记录": "Aucun pair connu pour le moment",
    "暂无已索引文件": "Aucun fichier indexé",
    "暂无归档版本": "Aucune version archivée",
    "暂无待审批请求": "Aucune demande en attente",
    "最近活跃": "Dernière activité",
    "有效期": "Expiration",
    "本地目录": "Dossier local",
    "本地目录绝对路径": "Chemin absolu du dossier local",
    "未命名设备": "Appareil sans nom",
    "未知设备": "Appareil inconnu",
    "标为已读": "Marquer comme lu",
    "永不过期": "N'expire jamais",
    "没有匹配的共享目录": "Aucun partage correspondant",
    "活跃共享": "Partages actifs",
    "浏览器链接": "Lien navigateur",
    "浏览器分享链接": "Lien de partage navigateur",
    "添加主机": "Ajouter un hôte",
    "添加共享目录": "Ajouter un partage",
    "点击复制节点 Peer ID": "Cliquer pour copier le Peer ID",
    "状态": "État",
    "状态与诊断": "Diagnostics",
    "生成一次性发送链接": "Créer un lien d'envoi à usage unique",
    "生成只读链接": "Créer un lien RO",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Générer un lien en lecture seule à usage unique avec expiration et livraison vérifiée",
    "生成读写链接": "Créer un lien RW",
    "生成邀请": "Créer une invitation",
    "申请加入": "Demander à rejoindre",
    "申请已拒绝": "Refusé",
    "留空则使用目录名": "Laisser vide pour utiliser le nom du dossier",
    "留空自动使用文件名": "Laisser vide pour utiliser le nom du fichier",
    "监听与网络": "Écoute et réseau",
    "目录": "Dossier",
    "确认告警": "Confirmer",
    "磁盘读写速率曲线": "Graphique d'E/S disque",
    "离线": "Hors ligne",
    "移除": "Retirer",
    "符号链接": "Lien symbolique",
    "等待提交": "En attente",
    "筛选": "Filtrer",
    "筛选名称、路径或类型…": "Filtrer par nom, chemin ou type…",
    "管理": "Gérer",
    "类型": "Type",
    "粘贴 M 开头的 33 字符主密钥": "Collez la clé principale M de 33 caractères",
    "粘贴共享密钥或文件夹链接": "Collez une clé de partage ou un lien de dossier",
    "粘贴发送方生成的 rslsync://... 链接": "Collez le lien rslsync://... de l'expéditeur",
    "系统": "Système",
    "级别": "Niveau",
    "节点": "Nœud",
    "节点概览": "Aperçu du nœud",
    "节点设置": "Paramètres du nœud",
    "节点设置已保存": "Paramètres du nœud enregistrés",
    "角色": "Rôle",
    "解析预览": "Aperçu",
    "解除关联": "Dissocier",
    "警告": "Avertissement",
    "设备": "Appareil",
    "设备 ID": "ID de l'appareil",
    "设备名称": "Nom de l'appareil",
    "设置": "Paramètres",
    "请先粘贴分享链接": "Collez d'abord un lien de partage",
    "请粘贴共享密钥或链接": "Collez une clé ou un lien de partage",
    "请粘贴分享链接": "Collez un lien de partage",
    "请输入 M 密钥": "Saisissez une clé M",
    "请输入合法的 [IPv6]:port": "Saisissez un [IPv6]:port valide",
    "请输入合法的 host:port": "Saisissez un host:port valide",
    "请输入至少一个文件或目录路径": "Saisissez au moins un chemin de fichier ou de dossier",
    "读写": "Lecture/écriture",
    "路径": "Chemin",
    "身份主共享已启用": "Partage d'identité principale activé",
    "身份名称": "Nom d'identité",
    "身份名称与状态": "Nom et état de l'identité",
    "输入 M 密钥关联设备": "Associer un appareil avec une clé M",
    "运行中": "En cours d'exécution",
    "还没有共享目录": "Aucun partage pour le moment",
    "还没有采样数据": "Aucun échantillon pour le moment",
    "还没有高级共享": "Aucun partage avancé pour le moment",
    "连接": "Connecter",
    "连接目录": "Connecter le dossier",
    "进度": "Progression",
    "选择性": "Sélective",
    "选择性同步": "Synchronisation sélective",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "L'activation de la synchronisation sélective conserve les fichiers téléchargés ; sa désactivation télécharge tous les fichiers disponibles.",
    "通过密钥或链接加入": "Rejoindre avec une clé ou un lien",
    "采样中": "Échantillonnage en cours",
    "重扫": "Réanalyser",
    "重置": "Réinitialiser",
    "重置会话统计": "Réinitialiser les statistiques de session",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Les invitations ne font que demander l'accès. Les membres peuvent synchroniser après approbation du propriétaire.",
    "邀请链接": "Lien d'invitation",
    "链接有效期 (TTL)": "TTL du lien",
    "链接附带的直连地址（可选，每行一个 host:port）": "Adresse directe intégrée au lien (facultatif, un host:port par ligne)",
    "错误": "Erreur",
    "需要 API Key 认证": "Clé API requise",
    "需要认证": "Authentification requise",
    "隧道压缩: 关闭": "Compression : désactivée",
    "额外已知发送端地址（可选，每行一个 host:port）": "Adresse connue supplémentaire de l'expéditeur (facultatif, un host:port par ligne)",
    "高级共享": "Partages avancés",
    "高级共享列表": "Liste des partages avancés",
    "高级首选项": "Préférences avancées",
    "默认同步模式已保存": "Mode de synchronisation par défaut enregistré",
    "默认存储目录": "Dossier de stockage par défaut",
    "默认模式": "Mode par défaut",
    "(已断开)": "(Déconnecté)",
    "(未挂载本地目录)": "(Aucun dossier local)",
    "(正在同步身份…)": "(Synchronisation de l'identité…)",
    " (本机)": " (cet appareil)",
  };

  const I18N_FR_PATTERNS = [
    [/^已断开 (\d+)$/, "Déconnecté $1"],
    [/^归档保留 (\d+) 天$/, "Archive $1 jours"],
    [/^在线对端: (\d+)$/, "Pairs en ligne : $1"],
    [/^最近同步: 尚未同步$/, "Dernière synchronisation : pas encore"],
    [/^最近同步: (.+)$/, "Dernière synchronisation : $1"],
    [/^流压缩: 开启$/, "Compression : activée"],
    [/^流压缩: 关闭$/, "Compression : désactivée"],
    [/流压缩: 开启/g, "Compression : activée"],
    [/流压缩: 关闭/g, "Compression : désactivée"],
    [/\((\d+) 节点\)/g, "($1 nœuds)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 nœuds)"],
    [/^映射 :(\d+)/, "Mappé :$1"],
    [/^错误: (.+)$/, "Erreur : $1"],
    [/^加载失败: (.+)$/, "Échec du chargement : $1"],
    [/^加载文件传输任务失败: (.+)$/, "Échec du chargement des tâches de transfert : $1"],
    [/^加载设备关联状态失败: (.+)$/, "Échec du chargement des appareils associés : $1"],
    [/^读取对端失败: (.+)$/, "Échec du chargement des pairs : $1"],
    [/^读取详情失败: (.+)$/, "Échec du chargement des détails : $1"],
    [/^解析失败: (.+)$/, "Échec de l'analyse : $1"],
    [/^默认接收目录: (.+)$/, "Dossier de réception par défaut : $1"],
    [/^已恢复: (.+)$/, "Restauré : $1"],
    [/^已暂停: (.+)$/, "En pause : $1"],
    [/^已触发重扫: (.+)$/, "Réanalyse démarrée : $1"],
    [/^已连接目录: (.+)$/, "Dossier connecté : $1"],
    [/^已添加共享: (.+)$/, "Partage ajouté : $1"],
    [/^已断开共享: (.+)$/, "Partage déconnecté : $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Retiré des appareils associés : $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "La clé $1 doit contenir $2 caractères (reçu $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Début de session : $1 ; tunnels terminés : $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (bleu) : $1 ; disque utilisé (vert) : $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Lecture disque (bleu) : $1 ; écriture (orange) : $2"],
    [/^已确认 · /, "Confirmé · "],
    [/^告警 · /, "Alerte · "],
  ];

  const I18N_DE = {
    "+ 添加共享": "+ Freigabe hinzufügen",
    "+ 添加第一个共享": "+ Erste Freigabe hinzufügen",
    "0 — 已断开": "0 — Getrennt",
    "0 — 已断开（手动连接目录）": "0 — Getrennt (Ordner manuell verbinden)",
    "0 — 默认顺序": "0 — Standardreihenfolge",
    "1 — 小文件优先": "1 — Kleinste Dateien zuerst",
    "1 — 选择性同步": "1 — Selektive Synchronisierung",
    "1 天": "1 Tag",
    "1 小时": "1 Stunde",
    "2 — 全量同步": "2 — Vollständige Synchronisierung",
    "2 — 大文件优先": "2 — Größte Dateien zuerst",
    "3 — 较旧修改优先": "3 — Älteste Änderungen zuerst",
    "3 天（默认）": "3 Tage (Standard)",
    "4 — 最新修改优先": "4 — Neueste Änderungen zuerst",
    "7 天": "7 Tage",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Klassische Standardfreigabe (v2, 33 Zeichen)",
    "A · 标准读写": "A · Standard RW",
    "B · 标准只读": "B · Standard RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU & Festplatte (letzte 15 Min.)",
    "CPU 和磁盘占用曲线": "Diagramm: CPU- und Festplattennutzung",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Verschlüsselte Freigabe (v3, Standard, unterstützt F-Replikat)",
    "D · 加密读写": "D · Verschlüsselt RW",
    "DHT 分布式发现": "DHT-Erkennung",
    "E · 加密只读": "E · Verschlüsselt RO",
    "F · 零知识密文": "F · Chiffretext-Replikat",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — SHA-256-Standardfreigabe (v4, 53 Zeichen)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "LAN-Erkennung",
    "M 主密钥（用于关联其他设备）": "M-Hauptschlüssel (zum Verknüpfen von Geräten)",
    "M 密钥（33 字符）": "M-Schlüssel (33 Zeichen)",
    "M · 身份主密钥": "M · Hauptschlüssel der Identität",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Relay-Fallback",
    "Tracker 发现": "Tracker-Erkennung",
    "host:port 或 [IPv6]:port": "host:port oder [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "Einmaliger Freigabelink (RO · läuft ab oder wird ungültig, wenn sich die Quelle ändert)",
    "一次性文件发送 / 接收": "Einmaliger Dateiversand / -empfang",
    "一次性发送任务已创建": "Einmaliger Sendeauftrag erstellt",
    "上传限速 (KiB/s，0 或 -1 不限)": "Upload-Limit (KiB/s, 0 oder -1 unbegrenzt)",
    "下载": "Herunterladen",
    "下载限速 (KiB/s，0 或 -1 不限)": "Download-Limit (KiB/s, 0 oder -1 unbegrenzt)",
    "不可用": "Nicht verfügbar",
    "不支持的密钥前缀": "Nicht unterstütztes Schlüsselpräfix",
    "不限": "Unbegrenzt",
    "仅保留配置与密钥，未挂载本地目录": "Nur Konfiguration und Schlüssel; kein lokaler Ordner eingebunden",
    "从所有关联设备移除": "Von meinen Geräten entfernen",
    "以连接节点。": "um sich mit diesem Knoten zu verbinden.",
    "任务名称（可选）": "Auftragsname (optional)",
    "传输": "Übertragung",
    "传输任务 (": "Übertragungsaufträge (",
    "传输中": "Wird übertragen",
    "传输优先级": "Übertragungspriorität",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Identität und Freigaben mit einem M-Hauptschlüssel geräteübergreifend synchronisieren",
    "使用已知主机": "Bekannte Hosts verwenden",
    "使用邀请加入": "Mit Einladung beitreten",
    "例如 My Sync Identity": "z. B. My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Direkte Adresse für Empfänger (optional, eine IP:port-Angabe pro Zeile)",
    "保存": "Speichern",
    "保存偏好": "Voreinstellungen speichern",
    "保存设置": "Einstellungen speichern",
    "信息": "Info",
    "偏好设置已保存": "Voreinstellungen gespeichert",
    "允许非空目录 (force)": "Nicht leeren Ordner zulassen (force)",
    "全局已暂停": "Global pausiert",
    "全部": "Alle",
    "全量": "Vollständig",
    "共享": "Freigabe",
    "共享密钥或链接": "Freigabeschlüssel oder Link",
    "共享模式": "Freigabemodus",
    "共享目录": "Freigaben",
    "共享详情": "Freigabedetails",
    "关闭": "Schließen",
    "分享链接": "Freigabelink",
    "分享链接（rslsync:// 或 btsync://）": "Freigabelink (rslsync:// oder btsync://)",
    "切换主题": "Design wechseln",
    "切换浅色/深色主题": "Helles/dunkles Design wechseln",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Erstellen Sie eine neue G/H-, A/B- oder verschlüsselte D/E/F-Freigabe oder treten Sie mit einem vorhandenen Schlüssel bei.",
    "创建并添加": "Erstellen & hinzufügen",
    "创建新身份 (生成 M 密钥)": "Neue Identität erstellen (M-Schlüssel generieren)",
    "创建高级共享": "Erweiterte Freigabe erstellen",
    "删除 24 小时前的日志": "Protokolle >24h löschen",
    "删除/替换时归档": "Bei Löschen/Ersetzen archivieren",
    "刷新": "Aktualisieren",
    "刷新任务": "Aufträge aktualisieren",
    "刷新列表": "Liste aktualisieren",
    "刷新状态": "Status aktualisieren",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Verwenden Sie beim Beitreten einen leeren Ordner. Lassen Sie die Adresse leer, um über LAN oder Tracker zu suchen. Geben Sie die Sync-Adresse ein (nicht die Web-UI); IPv6 in eckige Klammern setzen.",
    "加密副本密钥 (F · 零知识密文)": "Schlüssel für verschlüsseltes Replikat (F · Chiffretext)",
    "原因": "Grund",
    "历史": "Verlauf",
    "历史归档": "Archiv",
    "发送": "Senden",
    "发送文件": "Dateien senden",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Senden Sie die Einladung, um Zugriff anzufordern. Geben Sie eine erreichbare TCP-Sync-Adresse an, wenn die automatische Erkennung nicht verfügbar ist.",
    "取消": "Abbrechen",
    "取消下载": "Auswahl aufheben",
    "只读": "Schreibgeschützt",
    "只读密钥 (RO)": "Schreibgeschützter Schlüssel (RO)",
    "只读端覆盖本地改动": "Lokale Änderungen überschreiben (RO)",
    "同步中": "Wird synchronisiert",
    "同步偏好": "Voreinstellungen",
    "同步服务运行中": "Sync-Dienst läuft",
    "同步模式：": "Sync-Modus: ",
    "名称": "Name",
    "启用身份关联": "Identitätsverknüpfung aktivieren",
    "告警": "Warnmeldung",
    "告警与通知": "Warnmeldungen & Benachrichtigungen",
    "在线": "Online",
    "在线对端": "Online-Peers",
    "地址": "Adresse",
    "复制": "Kopieren",
    "复制失败，请手动选中复制": "Kopieren fehlgeschlagen; manuell auswählen und kopieren",
    "复制邀请": "Einladung kopieren",
    "复制链接": "Link kopieren",
    "大小": "Größe",
    "大小 / 进度": "Größe / Fortschritt",
    "完整同步": "Vollständige Synchronisierung",
    "密钥": "Schlüssel",
    "密钥与设置": "Schlüssel & Einstellungen",
    "对端": "Peers",
    "导出日志": "Protokolle exportieren",
    "尚未同步": "Noch nicht synchronisiert",
    "尚未配置已知主机": "Keine bekannten Hosts konfiguriert",
    "已关联设备": "Verknüpfte Geräte",
    "已创建或加入的共享": "Erstellte oder beigetretene Freigaben",
    "已加入下载": "Für Download ausgewählt",
    "已发现": "Entdeckt",
    "已取消选择": "Auswahl aufgehoben",
    "已复制到剪贴板": "In Zwischenablage kopiert",
    "已完成": "Abgeschlossen",
    "已开始接收文件": "Empfang von Dateien gestartet",
    "已恢复全局同步": "Globale Synchronisierung fortgesetzt",
    "已撤销": "Widerrufen",
    "已断开": "Getrennt",
    "已断开 0": "Getrennt 0",
    "已断开的共享": "Getrennte Freigaben",
    "已暂停": "Pausiert",
    "已暂停全局同步": "Globale Synchronisierung pausiert",
    "已更新设备名称": "Gerätename aktualisiert",
    "已添加已知主机": "Bekannter Host hinzugefügt",
    "已知主机": "Bekannte Hosts",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Bekannte Hosts (optional, eine host:port- oder [IPv6]:port-Angabe pro Zeile)",
    "已知关联设备地址（可选，每行一个 host:port）": "Adresse eines bekannten verknüpften Geräts (optional, eine host:port-Angabe pro Zeile)",
    "已移除主机": "Host entfernt",
    "已移除传输任务": "Übertragungsauftrag entfernt",
    "已解除设备关联": "Geräteverknüpfung aufgehoben",
    "已过期": "Abgelaufen",
    "已连接": "Verbunden",
    "带宽限制": "Bandbreitenlimits",
    "开始接收文件": "Dateien empfangen",
    "归档保留 30 天": "Archiv 30 Tage",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Archiv-Aufbewahrung in Tagen (sync_trash_ttl, 0 deaktiviert)",
    "归档时间": "Archiviert am",
    "归档自动清理已关闭": "Automatische Archivbereinigung deaktiviert",
    "当前密钥 (": "Aktueller Schlüssel (",
    "当前管理接口启用了访问保护，请输入": "Diese Verwaltungsoberfläche ist zugriffsgeschützt, bitte eingeben",
    "待发送的文件或目录绝对路径（每行一个）": "Absolute Pfade der zu sendenden Dateien oder Ordner (einer pro Zeile)",
    "待审批": "Ausstehend",
    "待审批请求": "Ausstehende Anfragen",
    "恢复": "Wiederherstellen",
    "恢复全局同步": "Synchronisierung fortsetzen",
    "成员权限": "Mitglieder",
    "所有者": "Eigentümer",
    "我的设备": "Meine Geräte",
    "我的设备（M 密钥身份关联）": "Meine Geräte (M-Schlüssel-Identitätsverknüpfung)",
    "所有者的 TCP 同步地址（可选）": "TCP-Sync-Adresse des Eigentümers (optional)",
    "批准为只读": "RO genehmigen",
    "批准为读写": "RW genehmigen",
    "拒绝申请": "Ablehnen",
    "接收": "Empfangen",
    "接收关联设备新共享的默认模式": "Standardmodus für neue Freigaben von verknüpften Geräten",
    "接收文件": "Dateien empfangen",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Zielordner (leer = Standard; Duplikate werden automatisch nummeriert)",
    "提供数据": "Stellt Daten bereit",
    "搜索": "Suchen",
    "搜索中": "Suche läuft",
    "搜索文件或目录…": "Dateien oder Ordner suchen…",
    "搜索首选项": "Voreinstellungen filtern",
    "撤销访问": "Widerrufen",
    "操作": "Aktionen",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Unterstützt Standardfreigaben (A/B, SHA-256 G/H), verschlüsselte Freigaben (D/E/F) und Freigaben mit Identitäts-Hauptschlüssel (M)",
    "改为只读": "Auf RO setzen",
    "改为读写": "Auf RW setzen",
    "改名": "Umbenennen",
    "无匹配历史": "Kein übereinstimmender Verlauf",
    "无匹配首选项": "Keine übereinstimmenden Voreinstellungen",
    "无当前告警": "Keine aktiven Warnmeldungen",
    "无效": "Ungültig",
    "无未读通知": "Keine ungelesenen Benachrichtigungen",
    "文件": "Dateien",
    "文件发送": "Dateien senden",
    "断开": "Trennen",
    "断开共享": "Freigabe trennen",
    "新共享默认模式": "Standardmodus für neue Freigaben",
    "新建共享": "Freigabe erstellen",
    "显示 .rsls 占位符（仅影响占位文件）": ".rsls-Platzhalter anzeigen (nur Platzhalterdateien)",
    "显示名称（可选）": "Anzeigename (optional)",
    "暂停": "Pausieren",
    "暂停同步": "Synchronisierung pausieren",
    "暂停此共享": "Diese Freigabe pausieren",
    "暂无一次性文件传输任务": "Keine einmaligen Übertragungsaufträge",
    "暂无已关联设备记录": "Noch keine verknüpften Geräte",
    "暂无已批准的成员": "Keine genehmigten Mitglieder",
    "暂无已知对端记录": "Noch keine bekannten Peers",
    "暂无已索引文件": "Keine indexierten Dateien",
    "暂无归档版本": "Keine archivierten Versionen",
    "暂无待审批请求": "Keine ausstehenden Anfragen",
    "最近活跃": "Zuletzt gesehen",
    "有效期": "Ablauf",
    "本地目录": "Lokaler Ordner",
    "本地目录绝对路径": "Absoluter Pfad des lokalen Ordners",
    "未命名设备": "Unbenanntes Gerät",
    "未知设备": "Unbekanntes Gerät",
    "标为已读": "Als gelesen markieren",
    "永不过期": "Läuft nie ab",
    "没有匹配的共享目录": "Keine übereinstimmenden Freigaben",
    "活跃共享": "Aktive Freigaben",
    "浏览器链接": "Browser-Link",
    "浏览器分享链接": "Browser-Freigabelink",
    "添加主机": "Host hinzufügen",
    "添加共享目录": "Freigabe hinzufügen",
    "点击复制节点 Peer ID": "Klicken, um Peer ID zu kopieren",
    "状态": "Status",
    "状态与诊断": "Diagnose",
    "生成一次性发送链接": "Einmaligen Sendelink erstellen",
    "生成只读链接": "RO-Link erstellen",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Erstellen Sie einen ablaufenden, einmaligen schreibgeschützten Link mit verifizierter Zustellung",
    "生成读写链接": "RW-Link erstellen",
    "生成邀请": "Einladung erstellen",
    "申请加入": "Beitritt anfragen",
    "申请已拒绝": "Abgelehnt",
    "留空则使用目录名": "Leer lassen, um den Ordnernamen zu verwenden",
    "留空自动使用文件名": "Leer lassen, um den Dateinamen zu verwenden",
    "监听与网络": "Listener & Netzwerk",
    "目录": "Ordner",
    "确认告警": "Bestätigen",
    "磁盘读写速率曲线": "Diagramm: Festplatten-E/A",
    "离线": "Offline",
    "移除": "Entfernen",
    "符号链接": "Symlink",
    "等待提交": "Wartet",
    "筛选": "Filtern",
    "筛选名称、路径或类型…": "Name, Pfad oder Typ filtern…",
    "管理": "Verwalten",
    "类型": "Typ",
    "粘贴 M 开头的 33 字符主密钥": "33-stelligen M-Hauptschlüssel einfügen",
    "粘贴共享密钥或文件夹链接": "Freigabeschlüssel oder Ordnerlink einfügen",
    "粘贴发送方生成的 rslsync://... 链接": "rslsync://...-Link des Absenders einfügen",
    "系统": "System",
    "级别": "Stufe",
    "节点": "Knoten",
    "节点概览": "Knotenübersicht",
    "节点设置": "Knoteneinstellungen",
    "节点设置已保存": "Knoteneinstellungen gespeichert",
    "角色": "Rolle",
    "解析预览": "Vorschau",
    "解除关联": "Verknüpfung aufheben",
    "警告": "Warnung",
    "设备": "Gerät",
    "设备 ID": "Geräte-ID",
    "设备名称": "Gerätename",
    "设置": "Einstellungen",
    "请先粘贴分享链接": "Zuerst einen Freigabelink einfügen",
    "请粘贴共享密钥或链接": "Freigabeschlüssel oder Link einfügen",
    "请粘贴分享链接": "Freigabelink einfügen",
    "请输入 M 密钥": "M-Schlüssel eingeben",
    "请输入合法的 [IPv6]:port": "Gültige [IPv6]:port-Angabe eingeben",
    "请输入合法的 host:port": "Gültige host:port-Angabe eingeben",
    "请输入至少一个文件或目录路径": "Mindestens einen Datei- oder Ordnerpfad eingeben",
    "读写": "Lesen/Schreiben",
    "路径": "Pfad",
    "身份主共享已启用": "Identitäts-Hauptfreigabe aktiviert",
    "身份名称": "Identitätsname",
    "身份名称与状态": "Identitätsname und Status",
    "输入 M 密钥关联设备": "Gerät mit M-Schlüssel verknüpfen",
    "运行中": "Läuft",
    "还没有共享目录": "Noch keine Freigaben",
    "还没有采样数据": "Noch keine Messwerte",
    "还没有高级共享": "Noch keine erweiterten Freigaben",
    "连接": "Verbinden",
    "连接目录": "Ordner verbinden",
    "进度": "Fortschritt",
    "选择性": "Selektiv",
    "选择性同步": "Selektive Synchronisierung",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "Das Aktivieren der selektiven Synchronisierung behält heruntergeladene Dateien; das Deaktivieren lädt alle verfügbaren Dateien herunter.",
    "通过密钥或链接加入": "Mit Schlüssel oder Link beitreten",
    "采样中": "Messung läuft",
    "重扫": "Erneut scannen",
    "重置": "Zurücksetzen",
    "重置会话统计": "Sitzungsstatistik zurücksetzen",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Einladungen dienen nur zur Zugriffsanforderung. Mitglieder können nach Genehmigung durch den Eigentümer synchronisieren.",
    "邀请链接": "Einladungslink",
    "链接有效期 (TTL)": "Link-TTL",
    "链接附带的直连地址（可选，每行一个 host:port）": "Im Link eingebettete direkte Adresse (optional, eine host:port-Angabe pro Zeile)",
    "错误": "Fehler",
    "需要 API Key 认证": "API Key erforderlich",
    "需要认证": "Authentifizierung erforderlich",
    "隧道压缩: 关闭": "Komprimierung: Aus",
    "额外已知发送端地址（可选，每行一个 host:port）": "Zusätzliche bekannte Absenderadresse (optional, eine host:port-Angabe pro Zeile)",
    "高级共享": "Erweiterte Freigaben",
    "高级共享列表": "Liste erweiterter Freigaben",
    "高级首选项": "Erweiterte Voreinstellungen",
    "默认同步模式已保存": "Standard-Sync-Modus gespeichert",
    "默认存储目录": "Standard-Speicherordner",
    "默认模式": "Standardmodus",
    "(已断开)": "(Getrennt)",
    "(未挂载本地目录)": "(Kein lokaler Ordner)",
    "(正在同步身份…)": "(Identität wird synchronisiert…)",
    " (本机)": " (dieses Gerät)",
  };

  const I18N_DE_PATTERNS = [
    [/^已断开 (\d+)$/, "Getrennt $1"],
    [/^归档保留 (\d+) 天$/, "Archiv $1 Tage"],
    [/^在线对端: (\d+)$/, "Online-Peers: $1"],
    [/^最近同步: 尚未同步$/, "Zuletzt synchronisiert: noch nie"],
    [/^最近同步: (.+)$/, "Zuletzt synchronisiert: $1"],
    [/^流压缩: 开启$/, "Komprimierung: Ein"],
    [/^流压缩: 关闭$/, "Komprimierung: Aus"],
    [/流压缩: 开启/g, "Komprimierung: Ein"],
    [/流压缩: 关闭/g, "Komprimierung: Aus"],
    [/\((\d+) 节点\)/g, "($1 Knoten)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 Knoten)"],
    [/^映射 :(\d+)/, "Zugeordnet :$1"],
    [/^错误: (.+)$/, "Fehler: $1"],
    [/^加载失败: (.+)$/, "Laden fehlgeschlagen: $1"],
    [/^加载文件传输任务失败: (.+)$/, "Übertragungsaufträge konnten nicht geladen werden: $1"],
    [/^加载设备关联状态失败: (.+)$/, "Verknüpfte Geräte konnten nicht geladen werden: $1"],
    [/^读取对端失败: (.+)$/, "Peers konnten nicht geladen werden: $1"],
    [/^读取详情失败: (.+)$/, "Details konnten nicht geladen werden: $1"],
    [/^解析失败: (.+)$/, "Parsen fehlgeschlagen: $1"],
    [/^默认接收目录: (.+)$/, "Standard-Empfangsordner: $1"],
    [/^已恢复: (.+)$/, "Wiederhergestellt: $1"],
    [/^已暂停: (.+)$/, "Pausiert: $1"],
    [/^已触发重扫: (.+)$/, "Erneuter Scan gestartet: $1"],
    [/^已连接目录: (.+)$/, "Verbundener Ordner: $1"],
    [/^已添加共享: (.+)$/, "Freigabe hinzugefügt: $1"],
    [/^已断开共享: (.+)$/, "Freigabe getrennt: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Von verknüpften Geräten entfernt: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "$1-Schlüssel muss $2 Zeichen lang sein (erhalten: $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Sitzungsbeginn: $1; abgeschlossene Tunnel: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (blau): $1; Festplattenbelegung (grün): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Festplatten-Lesen (blau): $1; Schreiben (orange): $2"],
    [/^已确认 · /, "Bestätigt · "],
    [/^告警 · /, "Warnmeldung · "],
  ];

  const I18N_PT = {
    "+ 添加共享": "+ Adicionar compartilhamento",
    "+ 添加第一个共享": "+ Adicionar primeiro compartilhamento",
    "0 — 已断开": "0 — Desconectado",
    "0 — 已断开（手动连接目录）": "0 — Desconectado (conectar pasta manualmente)",
    "0 — 默认顺序": "0 — Ordem padrão",
    "1 — 小文件优先": "1 — Arquivos menores primeiro",
    "1 — 选择性同步": "1 — Sincronização seletiva",
    "1 天": "1 dia",
    "1 小时": "1 hora",
    "2 — 全量同步": "2 — Sincronização completa",
    "2 — 大文件优先": "2 — Arquivos maiores primeiro",
    "3 — 较旧修改优先": "3 — Modificações mais antigas primeiro",
    "3 天（默认）": "3 dias (padrão)",
    "4 — 最新修改优先": "4 — Modificações mais recentes primeiro",
    "7 天": "7 dias",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Compartilhamento padrão clássico (v2, 33 caracteres)",
    "A · 标准读写": "A · Padrão RW",
    "B · 标准只读": "B · Padrão RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU e disco (últimos 15 min)",
    "CPU 和磁盘占用曲线": "Gráfico de uso de CPU e disco",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Compartilhamento criptografado (v3, padrão, suporta réplica F)",
    "D · 加密读写": "D · Criptografado RW",
    "DHT 分布式发现": "Descoberta DHT",
    "E · 加密只读": "E · Criptografado RO",
    "F · 零知识密文": "F · Réplica de texto cifrado",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — Compartilhamento padrão SHA-256 (v4, 53 caracteres)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "Descoberta LAN",
    "M 主密钥（用于关联其他设备）": "Chave mestra M (para vincular dispositivos)",
    "M 密钥（33 字符）": "Chave M (33 caracteres)",
    "M · 身份主密钥": "M · Chave mestra de identidade",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Fallback via Relay",
    "Tracker 发现": "Descoberta por Tracker",
    "host:port 或 [IPv6]:port": "host:port ou [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "Link de compartilhamento de uso único (RO · expira ou é invalidado se a origem mudar)",
    "一次性文件发送 / 接收": "Envio / recebimento de arquivos de uso único",
    "一次性发送任务已创建": "Tarefa de envio de uso único criada",
    "上传限速 (KiB/s，0 或 -1 不限)": "Limite de upload (KiB/s, 0 ou -1 ilimitado)",
    "下载": "Baixar",
    "下载限速 (KiB/s，0 或 -1 不限)": "Limite de download (KiB/s, 0 ou -1 ilimitado)",
    "不可用": "Indisponível",
    "不支持的密钥前缀": "Prefixo de chave não suportado",
    "不限": "Ilimitado",
    "仅保留配置与密钥，未挂载本地目录": "Somente configurações e chaves; nenhuma pasta local montada",
    "从所有关联设备移除": "Remover dos meus dispositivos",
    "以连接节点。": "para conectar a este nó.",
    "任务名称（可选）": "Nome da tarefa (opcional)",
    "传输": "Transferência",
    "传输任务 (": "Tarefas de transferência (",
    "传输中": "Transferindo",
    "传输优先级": "Prioridade de transferência",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Sincronize identidade e compartilhamentos entre dispositivos usando uma chave mestra M",
    "使用已知主机": "Usar hosts conhecidos",
    "使用邀请加入": "Participar com convite",
    "例如 My Sync Identity": "ex.: My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Endereço direto para o destinatário (opcional, um IP:port por linha)",
    "保存": "Salvar",
    "保存偏好": "Salvar preferências",
    "保存设置": "Salvar configurações",
    "信息": "Informações",
    "偏好设置已保存": "Preferências salvas",
    "允许非空目录 (force)": "Permitir pasta não vazia (force)",
    "全局已暂停": "Pausado globalmente",
    "全部": "Todos",
    "全量": "Completa",
    "共享": "Compartilhamento",
    "共享密钥或链接": "Chave ou link de compartilhamento",
    "共享模式": "Modo de compartilhamento",
    "共享目录": "Compartilhamentos",
    "共享详情": "Detalhes do compartilhamento",
    "关闭": "Fechar",
    "分享链接": "Link de compartilhamento",
    "分享链接（rslsync:// 或 btsync://）": "Link de compartilhamento (rslsync:// ou btsync://)",
    "切换主题": "Alternar tema",
    "切换浅色/深色主题": "Alternar tema claro/escuro",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Crie um novo compartilhamento G/H, A/B ou criptografado D/E/F, ou participe com uma chave existente.",
    "创建并添加": "Criar e adicionar",
    "创建新身份 (生成 M 密钥)": "Criar nova identidade (gerar chave M)",
    "创建高级共享": "Criar compartilhamento avançado",
    "删除 24 小时前的日志": "Excluir logs >24h",
    "删除/替换时归档": "Arquivar ao excluir/substituir",
    "刷新": "Atualizar",
    "刷新任务": "Atualizar tarefas",
    "刷新列表": "Atualizar lista",
    "刷新状态": "Atualizar status",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Use uma pasta vazia ao participar. Deixe o endereço em branco para descobrir via LAN ou Tracker. Informe o endereço de sincronização (não o da Web UI); coloque endereços IPv6 entre colchetes.",
    "加密副本密钥 (F · 零知识密文)": "Chave de réplica criptografada (F · texto cifrado)",
    "原因": "Motivo",
    "历史": "Histórico",
    "历史归档": "Arquivo",
    "发送": "Enviar",
    "发送文件": "Enviar arquivos",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Envie o convite para solicitar acesso. Forneça um endereço de sincronização TCP acessível se a descoberta automática não estiver disponível.",
    "取消": "Cancelar",
    "取消下载": "Desmarcar",
    "只读": "Somente leitura",
    "只读密钥 (RO)": "Chave somente leitura (RO)",
    "只读端覆盖本地改动": "Sobrescrever alterações locais (RO)",
    "同步中": "Sincronizando",
    "同步偏好": "Preferências",
    "同步服务运行中": "Serviço de sincronização em execução",
    "同步模式：": "Modo de sincronização: ",
    "名称": "Nome",
    "启用身份关联": "Ativar vínculo de identidade",
    "告警": "Alerta",
    "告警与通知": "Alertas e notificações",
    "在线": "Online",
    "在线对端": "Pares online",
    "地址": "Endereço",
    "复制": "Copiar",
    "复制失败，请手动选中复制": "Falha ao copiar; selecione e copie manualmente",
    "复制邀请": "Copiar convite",
    "复制链接": "Copiar link",
    "大小": "Tamanho",
    "大小 / 进度": "Tamanho / Progresso",
    "完整同步": "Sincronização completa",
    "密钥": "Chave",
    "密钥与设置": "Chaves e configurações",
    "对端": "Pares",
    "导出日志": "Exportar logs",
    "尚未同步": "Ainda não sincronizado",
    "尚未配置已知主机": "Nenhum host conhecido configurado",
    "已关联设备": "Dispositivos vinculados",
    "已创建或加入的共享": "Compartilhamentos criados ou que você acessou",
    "已加入下载": "Selecionado para download",
    "已发现": "Descoberto",
    "已取消选择": "Desmarcado",
    "已复制到剪贴板": "Copiado para a área de transferência",
    "已完成": "Concluído",
    "已开始接收文件": "Começou a receber arquivos",
    "已恢复全局同步": "Sincronização global retomada",
    "已撤销": "Revogado",
    "已断开": "Desconectado",
    "已断开 0": "Desconectado 0",
    "已断开的共享": "Compartilhamentos desconectados",
    "已暂停": "Pausado",
    "已暂停全局同步": "Sincronização global pausada",
    "已更新设备名称": "Nome do dispositivo atualizado",
    "已添加已知主机": "Host conhecido adicionado",
    "已知主机": "Hosts conhecidos",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Hosts conhecidos (opcional, um host:port ou [IPv6]:port por linha)",
    "已知关联设备地址（可选，每行一个 host:port）": "Endereço conhecido de dispositivo vinculado (opcional, um host:port por linha)",
    "已移除主机": "Host removido",
    "已移除传输任务": "Tarefa de transferência removida",
    "已解除设备关联": "Dispositivo desvinculado",
    "已过期": "Expirado",
    "已连接": "Conectado",
    "带宽限制": "Limites de banda",
    "开始接收文件": "Receber arquivos",
    "归档保留 30 天": "Arquivar por 30 dias",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Dias de retenção do arquivo (sync_trash_ttl, 0 desativa)",
    "归档时间": "Arquivado em",
    "归档自动清理已关闭": "Limpeza automática do arquivo desativada",
    "当前密钥 (": "Chave atual (",
    "当前管理接口启用了访问保护，请输入": "Esta interface de gerenciamento requer autenticação; insira",
    "待发送的文件或目录绝对路径（每行一个）": "Caminhos absolutos dos arquivos ou pastas a enviar (um por linha)",
    "待审批": "Pendente",
    "待审批请求": "Solicitações pendentes",
    "恢复": "Restaurar",
    "恢复全局同步": "Retomar sincronização",
    "成员权限": "Membros",
    "所有者": "Proprietário",
    "我的设备": "Meus dispositivos",
    "我的设备（M 密钥身份关联）": "Meus dispositivos (vínculo de identidade por chave M)",
    "所有者的 TCP 同步地址（可选）": "Endereço de sincronização TCP do proprietário (opcional)",
    "批准为只读": "Aprovar RO",
    "批准为读写": "Aprovar RW",
    "拒绝申请": "Negar",
    "接收": "Receber",
    "接收关联设备新共享的默认模式": "Modo padrão para novos compartilhamentos de dispositivos vinculados",
    "接收文件": "Receber arquivos",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Pasta de destino (em branco usa o padrão; duplicados são numerados automaticamente)",
    "提供数据": "Fornecendo dados",
    "搜索": "Pesquisar",
    "搜索中": "Pesquisando",
    "搜索文件或目录…": "Pesquisar arquivos ou pastas…",
    "搜索首选项": "Filtrar preferências",
    "撤销访问": "Revogar",
    "操作": "Ações",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Suporta compartilhamentos padrão (A/B, SHA-256 G/H), criptografados (D/E/F) e de identidade mestra (M)",
    "改为只读": "Definir RO",
    "改为读写": "Definir RW",
    "改名": "Renomear",
    "无匹配历史": "Nenhum histórico correspondente",
    "无匹配首选项": "Nenhuma preferência correspondente",
    "无当前告警": "Nenhum alerta ativo",
    "无效": "Inválido",
    "无未读通知": "Nenhuma notificação não lida",
    "文件": "Arquivos",
    "文件发送": "Enviar arquivos",
    "断开": "Desconectar",
    "断开共享": "Desconectar compartilhamento",
    "新共享默认模式": "Modo padrão para novos compartilhamentos",
    "新建共享": "Criar compartilhamento",
    "显示 .rsls 占位符（仅影响占位文件）": "Mostrar placeholders .rsls (somente arquivos placeholder)",
    "显示名称（可选）": "Nome de exibição (opcional)",
    "暂停": "Pausar",
    "暂停同步": "Pausar sincronização",
    "暂停此共享": "Pausar este compartilhamento",
    "暂无一次性文件传输任务": "Nenhuma tarefa de transferência de uso único",
    "暂无已关联设备记录": "Nenhum dispositivo vinculado ainda",
    "暂无已批准的成员": "Nenhum membro aprovado",
    "暂无已知对端记录": "Nenhum par conhecido ainda",
    "暂无已索引文件": "Nenhum arquivo indexado",
    "暂无归档版本": "Nenhuma versão arquivada",
    "暂无待审批请求": "Nenhuma solicitação pendente",
    "最近活跃": "Visto por último",
    "有效期": "Validade",
    "本地目录": "Pasta local",
    "本地目录绝对路径": "Caminho absoluto da pasta local",
    "未命名设备": "Dispositivo sem nome",
    "未知设备": "Dispositivo desconhecido",
    "标为已读": "Marcar como lido",
    "永不过期": "Nunca expira",
    "没有匹配的共享目录": "Nenhum compartilhamento correspondente",
    "活跃共享": "Compartilhamentos ativos",
    "浏览器链接": "Link do navegador",
    "浏览器分享链接": "Link de compartilhamento do navegador",
    "添加主机": "Adicionar host",
    "添加共享目录": "Adicionar compartilhamento",
    "点击复制节点 Peer ID": "Clique para copiar o Peer ID",
    "状态": "Status",
    "状态与诊断": "Diagnósticos",
    "生成一次性发送链接": "Criar link de envio de uso único",
    "生成只读链接": "Criar link RO",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Gere um link somente leitura de uso único e com validade, com entrega verificada",
    "生成读写链接": "Criar link RW",
    "生成邀请": "Criar convite",
    "申请加入": "Solicitar participação",
    "申请已拒绝": "Negado",
    "留空则使用目录名": "Deixe em branco para usar o nome da pasta",
    "留空自动使用文件名": "Deixe em branco para usar o nome do arquivo",
    "监听与网络": "Listener e rede",
    "目录": "Pasta",
    "确认告警": "Confirmar",
    "磁盘读写速率曲线": "Gráfico de E/S de disco",
    "离线": "Offline",
    "移除": "Remover",
    "符号链接": "Link simbólico",
    "等待提交": "Aguardando",
    "筛选": "Filtrar",
    "筛选名称、路径或类型…": "Filtrar nome, caminho ou tipo…",
    "管理": "Gerenciar",
    "类型": "Tipo",
    "粘贴 M 开头的 33 字符主密钥": "Cole a chave mestra M de 33 caracteres",
    "粘贴共享密钥或文件夹链接": "Cole a chave de compartilhamento ou link da pasta",
    "粘贴发送方生成的 rslsync://... 链接": "Cole o link rslsync://... do remetente",
    "系统": "Sistema",
    "级别": "Nível",
    "节点": "Nó",
    "节点概览": "Visão geral do nó",
    "节点设置": "Configurações do nó",
    "节点设置已保存": "Configurações do nó salvas",
    "角色": "Função",
    "解析预览": "Pré-visualização",
    "解除关联": "Desvincular",
    "警告": "Aviso",
    "设备": "Dispositivo",
    "设备 ID": "ID do dispositivo",
    "设备名称": "Nome do dispositivo",
    "设置": "Configurações",
    "请先粘贴分享链接": "Cole primeiro um link de compartilhamento",
    "请粘贴共享密钥或链接": "Cole uma chave ou link de compartilhamento",
    "请粘贴分享链接": "Cole um link de compartilhamento",
    "请输入 M 密钥": "Insira uma chave M",
    "请输入合法的 [IPv6]:port": "Insira um [IPv6]:port válido",
    "请输入合法的 host:port": "Insira um host:port válido",
    "请输入至少一个文件或目录路径": "Insira pelo menos um caminho de arquivo ou pasta",
    "读写": "Leitura/gravação",
    "路径": "Caminho",
    "身份主共享已启用": "Compartilhamento de identidade mestra ativado",
    "身份名称": "Nome da identidade",
    "身份名称与状态": "Nome e status da identidade",
    "输入 M 密钥关联设备": "Vincular dispositivo com chave M",
    "运行中": "Em execução",
    "还没有共享目录": "Nenhum compartilhamento ainda",
    "还没有采样数据": "Nenhuma amostra ainda",
    "还没有高级共享": "Nenhum compartilhamento avançado ainda",
    "连接": "Conectar",
    "连接目录": "Conectar pasta",
    "进度": "Progresso",
    "选择性": "Seletiva",
    "选择性同步": "Sincronização seletiva",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "Ativar a sincronização seletiva mantém os arquivos baixados; desativá-la baixa todos os arquivos disponíveis.",
    "通过密钥或链接加入": "Participar com chave ou link",
    "采样中": "Coletando amostras",
    "重扫": "Reescanear",
    "重置": "Redefinir",
    "重置会话统计": "Redefinir estatísticas da sessão",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Os convites apenas solicitam acesso. Os membros podem sincronizar após a aprovação do proprietário.",
    "邀请链接": "Link de convite",
    "链接有效期 (TTL)": "TTL do link",
    "链接附带的直连地址（可选，每行一个 host:port）": "Endereço direto incorporado ao link (opcional, um host:port por linha)",
    "错误": "Erro",
    "需要 API Key 认证": "API Key necessária",
    "需要认证": "Autenticação necessária",
    "隧道压缩: 关闭": "Compressão: Desativada",
    "额外已知发送端地址（可选，每行一个 host:port）": "Endereço conhecido adicional do remetente (opcional, um host:port por linha)",
    "高级共享": "Compartilhamentos avançados",
    "高级共享列表": "Lista de compartilhamentos avançados",
    "高级首选项": "Preferências avançadas",
    "默认同步模式已保存": "Modo de sincronização padrão salvo",
    "默认存储目录": "Pasta de armazenamento padrão",
    "默认模式": "Modo padrão",
    "(已断开)": "(Desconectado)",
    "(未挂载本地目录)": "(Sem pasta local)",
    "(正在同步身份…)": "(Sincronizando identidade…)",
    " (本机)": " (este dispositivo)",
  };

  const I18N_PT_PATTERNS = [
    [/^已断开 (\d+)$/, "Desconectado $1"],
    [/^归档保留 (\d+) 天$/, "Arquivar por $1 dias"],
    [/^在线对端: (\d+)$/, "Pares online: $1"],
    [/^最近同步: 尚未同步$/, "Última sincronização: ainda não"],
    [/^最近同步: (.+)$/, "Última sincronização: $1"],
    [/^流压缩: 开启$/, "Compressão: Ativada"],
    [/^流压缩: 关闭$/, "Compressão: Desativada"],
    [/流压缩: 开启/g, "Compressão: Ativada"],
    [/流压缩: 关闭/g, "Compressão: Desativada"],
    [/\((\d+) 节点\)/g, "($1 nós)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 nós)"],
    [/^映射 :(\d+)/, "Mapeado :$1"],
    [/^错误: (.+)$/, "Erro: $1"],
    [/^加载失败: (.+)$/, "Falha ao carregar: $1"],
    [/^加载文件传输任务失败: (.+)$/, "Falha ao carregar tarefas de transferência: $1"],
    [/^加载设备关联状态失败: (.+)$/, "Falha ao carregar dispositivos vinculados: $1"],
    [/^读取对端失败: (.+)$/, "Falha ao carregar pares: $1"],
    [/^读取详情失败: (.+)$/, "Falha ao carregar detalhes: $1"],
    [/^解析失败: (.+)$/, "Falha ao analisar: $1"],
    [/^默认接收目录: (.+)$/, "Pasta de recebimento padrão: $1"],
    [/^已恢复: (.+)$/, "Restaurado: $1"],
    [/^已暂停: (.+)$/, "Pausado: $1"],
    [/^已触发重扫: (.+)$/, "Reescaneamento iniciado: $1"],
    [/^已连接目录: (.+)$/, "Pasta conectada: $1"],
    [/^已添加共享: (.+)$/, "Compartilhamento adicionado: $1"],
    [/^已断开共享: (.+)$/, "Compartilhamento desconectado: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Removido dos dispositivos vinculados: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "A chave $1 deve ter $2 caracteres (recebidos $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Início da sessão: $1; túneis concluídos: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (azul): $1; Disco usado (verde): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Leitura de disco (azul): $1; Gravação (laranja): $2"],
    [/^已确认 · /, "Confirmado · "],
    [/^告警 · /, "Alerta · "],
  ];

  const I18N_IT = {
    "+ 添加共享": "+ Aggiungi condivisione",
    "+ 添加第一个共享": "+ Aggiungi la prima condivisione",
    "0 — 已断开": "0 — Disconnesso",
    "0 — 已断开（手动连接目录）": "0 — Disconnesso (collega la cartella manualmente)",
    "0 — 默认顺序": "0 — Ordine predefinito",
    "1 — 小文件优先": "1 — File più piccoli per primi",
    "1 — 选择性同步": "1 — Sincronizzazione selettiva",
    "1 天": "1 giorno",
    "1 小时": "1 ora",
    "2 — 全量同步": "2 — Sincronizzazione completa",
    "2 — 大文件优先": "2 — File più grandi per primi",
    "3 — 较旧修改优先": "3 — Modificati meno di recente per primi",
    "3 天（默认）": "3 giorni (predefinito)",
    "4 — 最新修改优先": "4 — Modificati più di recente per primi",
    "7 天": "7 giorni",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — Condivisione standard classica (v2, 33 caratteri)",
    "A · 标准读写": "A · RW standard",
    "B · 标准只读": "B · RO standard",
    "CPU 与磁盘（最近 15 分钟）": "CPU e disco (ultimi 15 min)",
    "CPU 和磁盘占用曲线": "Grafico di utilizzo di CPU e disco",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — Condivisione cifrata (v3, predefinita, supporta replica F)",
    "D · 加密读写": "D · RW cifrata",
    "DHT 分布式发现": "Rilevamento DHT",
    "E · 加密只读": "E · RO cifrata",
    "F · 零知识密文": "F · Replica in testo cifrato",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — Condivisione standard SHA-256 (v4, 53 caratteri)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "Rilevamento LAN",
    "M 主密钥（用于关联其他设备）": "Chiave master M (per collegare i dispositivi)",
    "M 密钥（33 字符）": "Chiave M (33 caratteri)",
    "M · 身份主密钥": "M · Chiave master di identità",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Fallback Relay",
    "Tracker 发现": "Rilevamento Tracker",
    "host:port 或 [IPv6]:port": "host:port o [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "Link di condivisione monouso (RO · scade o diventa non valido se la sorgente cambia)",
    "一次性文件发送 / 接收": "Invio / ricezione file monouso",
    "一次性发送任务已创建": "Attività di invio monouso creata",
    "上传限速 (KiB/s，0 或 -1 不限)": "Limite di upload (KiB/s, 0 o -1 illimitato)",
    "下载": "Scarica",
    "下载限速 (KiB/s，0 或 -1 不限)": "Limite di download (KiB/s, 0 o -1 illimitato)",
    "不可用": "Non disponibile",
    "不支持的密钥前缀": "Prefisso della chiave non supportato",
    "不限": "Illimitato",
    "仅保留配置与密钥，未挂载本地目录": "Solo configurazione e chiavi; nessuna cartella locale montata",
    "从所有关联设备移除": "Rimuovi dai miei dispositivi",
    "以连接节点。": "per collegarsi a questo nodo.",
    "任务名称（可选）": "Nome attività (facoltativo)",
    "传输": "Trasferimento",
    "传输任务 (": "Attività di trasferimento (",
    "传输中": "Trasferimento in corso",
    "传输优先级": "Priorità di trasferimento",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "Sincronizza identità e condivisioni tra dispositivi con una chiave master M",
    "使用已知主机": "Usa host noti",
    "使用邀请加入": "Partecipa con invito",
    "例如 My Sync Identity": "ad es. My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "Indirizzo diretto per il destinatario (facoltativo, un IP:porta per riga)",
    "保存": "Salva",
    "保存偏好": "Salva preferenze",
    "保存设置": "Salva impostazioni",
    "信息": "Info",
    "偏好设置已保存": "Preferenze salvate",
    "允许非空目录 (force)": "Consenti cartella non vuota (force)",
    "全局已暂停": "In pausa globale",
    "全部": "Tutto",
    "全量": "Completa",
    "共享": "Condivisione",
    "共享密钥或链接": "Chiave o link di condivisione",
    "共享模式": "Modalità di condivisione",
    "共享目录": "Condivisioni",
    "共享详情": "Dettagli condivisione",
    "关闭": "Chiudi",
    "分享链接": "Link di condivisione",
    "分享链接（rslsync:// 或 btsync://）": "Link di condivisione (rslsync:// o btsync://)",
    "切换主题": "Cambia tema",
    "切换浅色/深色主题": "Cambia tema chiaro/scuro",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "Crea una nuova condivisione G/H, A/B o cifrata D/E/F, oppure partecipa con una chiave esistente.",
    "创建并添加": "Crea e aggiungi",
    "创建新身份 (生成 M 密钥)": "Crea nuova identità (genera chiave M)",
    "创建高级共享": "Crea condivisione avanzata",
    "删除 24 小时前的日志": "Elimina log >24h",
    "删除/替换时归档": "Archivia in caso di eliminazione/sostituzione",
    "刷新": "Aggiorna",
    "刷新任务": "Aggiorna attività",
    "刷新列表": "Aggiorna elenco",
    "刷新状态": "Aggiorna stato",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "Per partecipare usa una cartella vuota. Lascia l'indirizzo vuoto per il rilevamento tramite LAN o Tracker. Inserisci l'indirizzo di sincronizzazione (non Web UI); racchiudi IPv6 tra parentesi quadre.",
    "加密副本密钥 (F · 零知识密文)": "Chiave replica cifrata (F · testo cifrato)",
    "原因": "Motivo",
    "历史": "Cronologia",
    "历史归档": "Archivio",
    "发送": "Invia",
    "发送文件": "Invia file",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "Invia l'invito per richiedere l'accesso. Fornisci un indirizzo di sincronizzazione TCP raggiungibile se il rilevamento automatico non è disponibile.",
    "取消": "Annulla",
    "取消下载": "Deseleziona",
    "只读": "Sola lettura",
    "只读密钥 (RO)": "Chiave di sola lettura (RO)",
    "只读端覆盖本地改动": "Sovrascrivi le modifiche locali (RO)",
    "同步中": "Sincronizzazione in corso",
    "同步偏好": "Preferenze",
    "同步服务运行中": "Servizio di sincronizzazione attivo",
    "同步模式：": "Modalità di sincronizzazione: ",
    "名称": "Nome",
    "启用身份关联": "Attiva collegamento identità",
    "告警": "Avviso",
    "告警与通知": "Avvisi e notifiche",
    "在线": "Online",
    "在线对端": "Peer online",
    "地址": "Indirizzo",
    "复制": "Copia",
    "复制失败，请手动选中复制": "Copia non riuscita; seleziona e copia manualmente",
    "复制邀请": "Copia invito",
    "复制链接": "Copia link",
    "大小": "Dimensione",
    "大小 / 进度": "Dimensione / Avanzamento",
    "完整同步": "Sincronizzazione completa",
    "密钥": "Chiave",
    "密钥与设置": "Chiavi e impostazioni",
    "对端": "Peer",
    "导出日志": "Esporta log",
    "尚未同步": "Non ancora sincronizzato",
    "尚未配置已知主机": "Nessun host noto configurato",
    "已关联设备": "Dispositivi collegati",
    "已创建或加入的共享": "Condivisioni create o a cui hai partecipato",
    "已加入下载": "Selezionato per il download",
    "已发现": "Rilevato",
    "已取消选择": "Deselezionato",
    "已复制到剪贴板": "Copiato negli appunti",
    "已完成": "Completato",
    "已开始接收文件": "Ricezione file avviata",
    "已恢复全局同步": "Sincronizzazione globale ripresa",
    "已撤销": "Revocato",
    "已断开": "Disconnesso",
    "已断开 0": "Disconnesso 0",
    "已断开的共享": "Condivisioni disconnesse",
    "已暂停": "In pausa",
    "已暂停全局同步": "Sincronizzazione globale in pausa",
    "已更新设备名称": "Nome dispositivo aggiornato",
    "已添加已知主机": "Host noto aggiunto",
    "已知主机": "Host noti",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "Host noti (facoltativo, un host:port o [IPv6]:port per riga)",
    "已知关联设备地址（可选，每行一个 host:port）": "Indirizzo dispositivo collegato noto (facoltativo, un host:port per riga)",
    "已移除主机": "Host rimosso",
    "已移除传输任务": "Attività di trasferimento rimossa",
    "已解除设备关联": "Collegamento dispositivo rimosso",
    "已过期": "Scaduto",
    "已连接": "Connesso",
    "带宽限制": "Limiti di velocità",
    "开始接收文件": "Ricevi file",
    "归档保留 30 天": "Archivio 30 giorni",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "Giorni di conservazione archivio (sync_trash_ttl, 0 disattiva)",
    "归档时间": "Archiviato il",
    "归档自动清理已关闭": "Pulizia automatica archivio disattivata",
    "当前密钥 (": "Chiave attuale (",
    "当前管理接口启用了访问保护，请输入": "Questa interfaccia di gestione richiede l'autenticazione; inserisci",
    "待发送的文件或目录绝对路径（每行一个）": "Percorsi assoluti di file o cartelle da inviare (uno per riga)",
    "待审批": "In attesa",
    "待审批请求": "Richieste in attesa",
    "恢复": "Ripristina",
    "恢复全局同步": "Riprendi sincronizzazione",
    "成员权限": "Membri",
    "所有者": "Proprietario",
    "我的设备": "I miei dispositivi",
    "我的设备（M 密钥身份关联）": "I miei dispositivi (collegamento identità con chiave M)",
    "所有者的 TCP 同步地址（可选）": "Indirizzo di sincronizzazione TCP del proprietario (facoltativo)",
    "批准为只读": "Approva RO",
    "批准为读写": "Approva RW",
    "拒绝申请": "Rifiuta",
    "接收": "Ricevi",
    "接收关联设备新共享的默认模式": "Modalità predefinita per le nuove condivisioni dai dispositivi collegati",
    "接收文件": "Ricevi file",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "Cartella di destinazione (vuota = predefinita; duplicati numerati automaticamente)",
    "提供数据": "Fornitura dati",
    "搜索": "Cerca",
    "搜索中": "Ricerca in corso",
    "搜索文件或目录…": "Cerca file o cartelle…",
    "搜索首选项": "Filtra preferenze",
    "撤销访问": "Revoca",
    "操作": "Azioni",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "Supporta condivisioni standard (A/B, SHA-256 G/H), cifrate (D/E/F) e di identità master (M)",
    "改为只读": "Imposta RO",
    "改为读写": "Imposta RW",
    "改名": "Rinomina",
    "无匹配历史": "Nessuna cronologia corrispondente",
    "无匹配首选项": "Nessuna preferenza corrispondente",
    "无当前告警": "Nessun avviso attivo",
    "无效": "Non valido",
    "无未读通知": "Nessuna notifica non letta",
    "文件": "File",
    "文件发送": "Invia file",
    "断开": "Disconnetti",
    "断开共享": "Disconnetti condivisione",
    "新共享默认模式": "Modalità predefinita per le nuove condivisioni",
    "新建共享": "Crea condivisione",
    "显示 .rsls 占位符（仅影响占位文件）": "Mostra segnaposto .rsls (solo file segnaposto)",
    "显示名称（可选）": "Nome visualizzato (facoltativo)",
    "暂停": "Sospendi",
    "暂停同步": "Sospendi sincronizzazione",
    "暂停此共享": "Sospendi questa condivisione",
    "暂无一次性文件传输任务": "Nessuna attività di trasferimento monouso",
    "暂无已关联设备记录": "Ancora nessun dispositivo collegato",
    "暂无已批准的成员": "Nessun membro approvato",
    "暂无已知对端记录": "Ancora nessun peer noto",
    "暂无已索引文件": "Nessun file indicizzato",
    "暂无归档版本": "Nessuna versione archiviata",
    "暂无待审批请求": "Nessuna richiesta in attesa",
    "最近活跃": "Ultima attività",
    "有效期": "Scadenza",
    "本地目录": "Cartella locale",
    "本地目录绝对路径": "Percorso assoluto della cartella locale",
    "未命名设备": "Dispositivo senza nome",
    "未知设备": "Dispositivo sconosciuto",
    "标为已读": "Segna come letto",
    "永不过期": "Non scade mai",
    "没有匹配的共享目录": "Nessuna condivisione corrispondente",
    "活跃共享": "Condivisioni attive",
    "浏览器链接": "Link browser",
    "浏览器分享链接": "Link di condivisione browser",
    "添加主机": "Aggiungi host",
    "添加共享目录": "Aggiungi condivisione",
    "点击复制节点 Peer ID": "Fai clic per copiare il Peer ID del nodo",
    "状态": "Stato",
    "状态与诊断": "Diagnostica",
    "生成一次性发送链接": "Crea link di invio monouso",
    "生成只读链接": "Crea link RO",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "Genera un link di sola lettura monouso con scadenza e consegna verificata",
    "生成读写链接": "Crea link RW",
    "生成邀请": "Crea invito",
    "申请加入": "Richiedi partecipazione",
    "申请已拒绝": "Rifiutato",
    "留空则使用目录名": "Lascia vuoto per usare il nome della cartella",
    "留空自动使用文件名": "Lascia vuoto per usare il nome del file",
    "监听与网络": "Listener e rete",
    "目录": "Cartella",
    "确认告警": "Conferma",
    "磁盘读写速率曲线": "Grafico I/O disco",
    "离线": "Offline",
    "移除": "Rimuovi",
    "符号链接": "Link simbolico",
    "等待提交": "In attesa di invio",
    "筛选": "Filtra",
    "筛选名称、路径或类型…": "Filtra nome, percorso o tipo…",
    "管理": "Gestisci",
    "类型": "Tipo",
    "粘贴 M 开头的 33 字符主密钥": "Incolla la chiave master M di 33 caratteri",
    "粘贴共享密钥或文件夹链接": "Incolla chiave di condivisione o link cartella",
    "粘贴发送方生成的 rslsync://... 链接": "Incolla il link rslsync://... del mittente",
    "系统": "Sistema",
    "级别": "Livello",
    "节点": "Nodo",
    "节点概览": "Panoramica nodo",
    "节点设置": "Impostazioni nodo",
    "节点设置已保存": "Impostazioni nodo salvate",
    "角色": "Ruolo",
    "解析预览": "Anteprima",
    "解除关联": "Scollega",
    "警告": "Avvertenza",
    "设备": "Dispositivo",
    "设备 ID": "ID dispositivo",
    "设备名称": "Nome dispositivo",
    "设置": "Impostazioni",
    "请先粘贴分享链接": "Incolla prima un link di condivisione",
    "请粘贴共享密钥或链接": "Incolla una chiave o un link di condivisione",
    "请粘贴分享链接": "Incolla un link di condivisione",
    "请输入 M 密钥": "Inserisci una chiave M",
    "请输入合法的 [IPv6]:port": "Inserisci un [IPv6]:port valido",
    "请输入合法的 host:port": "Inserisci un host:port valido",
    "请输入至少一个文件或目录路径": "Inserisci almeno un percorso di file o cartella",
    "读写": "Lettura/scrittura",
    "路径": "Percorso",
    "身份主共享已启用": "Condivisione identità master attiva",
    "身份名称": "Nome identità",
    "身份名称与状态": "Nome e stato identità",
    "输入 M 密钥关联设备": "Collega dispositivo con chiave M",
    "运行中": "In esecuzione",
    "还没有共享目录": "Ancora nessuna condivisione",
    "还没有采样数据": "Ancora nessun campione",
    "还没有高级共享": "Ancora nessuna condivisione avanzata",
    "连接": "Connetti",
    "连接目录": "Connetti cartella",
    "进度": "Avanzamento",
    "选择性": "Selettiva",
    "选择性同步": "Sincronizzazione selettiva",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "Attivare la sincronizzazione selettiva conserva i file scaricati; disattivarla scarica tutti i file disponibili.",
    "通过密钥或链接加入": "Partecipa con chiave o link",
    "采样中": "Campionamento in corso",
    "重扫": "Scansiona di nuovo",
    "重置": "Reimposta",
    "重置会话统计": "Reimposta statistiche sessione",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "Gli inviti consentono solo di richiedere l'accesso. I membri possono sincronizzare dopo l'approvazione del proprietario.",
    "邀请链接": "Link di invito",
    "链接有效期 (TTL)": "TTL link",
    "链接附带的直连地址（可选，每行一个 host:port）": "Indirizzo diretto incorporato nel link (facoltativo, un host:port per riga)",
    "错误": "Errore",
    "需要 API Key 认证": "Chiave API richiesta",
    "需要认证": "Autenticazione richiesta",
    "隧道压缩: 关闭": "Compressione: Disattivata",
    "额外已知发送端地址（可选，每行一个 host:port）": "Indirizzo mittente noto aggiuntivo (facoltativo, un host:port per riga)",
    "高级共享": "Condivisioni avanzate",
    "高级共享列表": "Elenco condivisioni avanzate",
    "高级首选项": "Preferenze avanzate",
    "默认同步模式已保存": "Modalità di sincronizzazione predefinita salvata",
    "默认存储目录": "Cartella di archiviazione predefinita",
    "默认模式": "Modalità predefinita",
    "(已断开)": "(Disconnesso)",
    "(未挂载本地目录)": "(Nessuna cartella locale)",
    "(正在同步身份…)": "(Sincronizzazione identità…)",
    " (本机)": " (questo dispositivo)",
  };

  const I18N_IT_PATTERNS = [
    [/^已断开 (\d+)$/, "Disconnesso $1"],
    [/^归档保留 (\d+) 天$/, "Archivio $1 giorni"],
    [/^在线对端: (\d+)$/, "Peer online: $1"],
    [/^最近同步: 尚未同步$/, "Ultima sincronizzazione: non ancora"],
    [/^最近同步: (.+)$/, "Ultima sincronizzazione: $1"],
    [/^流压缩: 开启$/, "Compressione: Attivata"],
    [/^流压缩: 关闭$/, "Compressione: Disattivata"],
    [/流压缩: 开启/g, "Compressione: Attivata"],
    [/流压缩: 关闭/g, "Compressione: Disattivata"],
    [/\((\d+) 节点\)/g, "($1 nodi)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 nodi)"],
    [/^映射 :(\d+)/, "Mappato :$1"],
    [/^错误: (.+)$/, "Errore: $1"],
    [/^加载失败: (.+)$/, "Caricamento non riuscito: $1"],
    [/^加载文件传输任务失败: (.+)$/, "Caricamento attività di trasferimento non riuscito: $1"],
    [/^加载设备关联状态失败: (.+)$/, "Caricamento dispositivi collegati non riuscito: $1"],
    [/^读取对端失败: (.+)$/, "Caricamento peer non riuscito: $1"],
    [/^读取详情失败: (.+)$/, "Caricamento dettagli non riuscito: $1"],
    [/^解析失败: (.+)$/, "Analisi non riuscita: $1"],
    [/^默认接收目录: (.+)$/, "Cartella di ricezione predefinita: $1"],
    [/^已恢复: (.+)$/, "Ripristinato: $1"],
    [/^已暂停: (.+)$/, "In pausa: $1"],
    [/^已触发重扫: (.+)$/, "Nuova scansione avviata: $1"],
    [/^已连接目录: (.+)$/, "Cartella collegata: $1"],
    [/^已添加共享: (.+)$/, "Condivisione aggiunta: $1"],
    [/^已断开共享: (.+)$/, "Condivisione disconnessa: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "Rimosso dai dispositivi collegati: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "La chiave $1 deve avere $2 caratteri (attuali $3)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "Inizio sessione: $1; tunnel completati: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU (blu): $1; Disco utilizzato (verde): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "Lettura disco (blu): $1; Scrittura (arancione): $2"],
    [/^已确认 · /, "Confermato · "],
    [/^告警 · /, "Avviso · "],
  ];

  const I18N_JA = {
    "+ 添加共享": "+ 共有を追加",
    "+ 添加第一个共享": "+ 最初の共有を追加",
    "0 — 已断开": "0 — 切断済み",
    "0 — 已断开（手动连接目录）": "0 — 切断済み（フォルダーを手動で接続）",
    "0 — 默认顺序": "0 — デフォルトの順序",
    "1 — 小文件优先": "1 — 小さいファイル優先",
    "1 — 选择性同步": "1 — 選択的同期",
    "1 天": "1 日",
    "1 小时": "1 時間",
    "2 — 全量同步": "2 — 完全同期",
    "2 — 大文件优先": "2 — 大きいファイル優先",
    "3 — 较旧修改优先": "3 — 更新が古いもの優先",
    "3 天（默认）": "3 日（デフォルト）",
    "4 — 最新修改优先": "4 — 更新が新しいもの優先",
    "7 天": "7 日",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — クラシック標準共有（v2、33 文字）",
    "A · 标准读写": "A · 標準 RW",
    "B · 标准只读": "B · 標準 RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU とディスク（過去 15 分）",
    "CPU 和磁盘占用曲线": "CPU とディスク使用量グラフ",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — 暗号化共有（v3、デフォルト、F レプリカ対応）",
    "D · 加密读写": "D · 暗号化 RW",
    "DHT 分布式发现": "DHT 検出",
    "E · 加密只读": "E · 暗号化 RO",
    "F · 零知识密文": "F · 暗号文レプリカ",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — SHA-256 標準共有（v4、53 文字）",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "LAN 検出",
    "M 主密钥（用于关联其他设备）": "M マスターキー（デバイスのリンク用）",
    "M 密钥（33 字符）": "M キー（33 文字）",
    "M · 身份主密钥": "M · マスターアイデンティティキー",
    "Relay 中继": "Relay",
    "Relay 中继回退": "Relay フォールバック",
    "Tracker 发现": "Tracker 検出",
    "host:port 或 [IPv6]:port": "host:port または [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "ワンタイム共有リンク（RO · 有効期限切れ、またはソース変更時に無効化）",
    "一次性文件发送 / 接收": "ワンタイムファイル送信 / 受信",
    "一次性发送任务已创建": "ワンタイム送信ジョブを作成しました",
    "上传限速 (KiB/s，0 或 -1 不限)": "アップロード制限 (KiB/s、0 または -1 で無制限)",
    "下载": "ダウンロード",
    "下载限速 (KiB/s，0 或 -1 不限)": "ダウンロード制限 (KiB/s、0 または -1 で無制限)",
    "不可用": "利用不可",
    "不支持的密钥前缀": "サポートされていないキープレフィックス",
    "不限": "無制限",
    "仅保留配置与密钥，未挂载本地目录": "設定とキーのみ。ローカルフォルダーはマウントされていません",
    "从所有关联设备移除": "マイデバイスから削除",
    "以连接节点。": "を入力してこのノードに接続してください。",
    "任务名称（可选）": "ジョブ名（任意）",
    "传输": "転送",
    "传输任务 (": "転送ジョブ (",
    "传输中": "転送中",
    "传输优先级": "転送の優先度",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "M マスターキーを使用してデバイス間でアイデンティティと共有を同期",
    "使用已知主机": "既知のホストを使用",
    "使用邀请加入": "招待で参加",
    "例如 My Sync Identity": "例: My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "受信側への直接アドレス（任意、1 行に 1 つの IP:port）",
    "保存": "保存",
    "保存偏好": "環境設定を保存",
    "保存设置": "設定を保存",
    "信息": "情報",
    "偏好设置已保存": "環境設定を保存しました",
    "允许非空目录 (force)": "空でないフォルダーを許可 (force)",
    "全局已暂停": "全体で一時停止中",
    "全部": "すべて",
    "全量": "完全",
    "共享": "共有",
    "共享密钥或链接": "共有キーまたはリンク",
    "共享模式": "共有モード",
    "共享目录": "共有",
    "共享详情": "共有の詳細",
    "关闭": "閉じる",
    "分享链接": "共有リンク",
    "分享链接（rslsync:// 或 btsync://）": "共有リンク（rslsync:// または btsync://）",
    "切换主题": "テーマを切り替え",
    "切换浅色/深色主题": "ライト/ダークテーマを切り替え",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "新しい G/H、A/B、または暗号化 D/E/F 共有を作成するか、既存のキーで参加してください。",
    "创建并添加": "作成して追加",
    "创建新身份 (生成 M 密钥)": "新しいアイデンティティを作成 (M キーを生成)",
    "创建高级共享": "高度な共有を作成",
    "删除 24 小时前的日志": "24 時間より前のログを削除",
    "删除/替换时归档": "削除/置換時にアーカイブ",
    "刷新": "更新",
    "刷新任务": "ジョブを更新",
    "刷新列表": "一覧を更新",
    "刷新状态": "ステータスを更新",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "参加時は空のフォルダーを使用してください。アドレスを空欄にすると、LAN または Tracker 経由で検出します。同期アドレスを入力してください（Web UI ではありません）。IPv6 は角かっこで囲んでください。",
    "加密副本密钥 (F · 零知识密文)": "暗号化レプリカキー (F · 暗号文)",
    "原因": "理由",
    "历史": "履歴",
    "历史归档": "アーカイブ",
    "发送": "送信",
    "发送文件": "ファイルを送信",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "招待を送信してアクセスを申請してください。自動検出が利用できない場合は、到達可能な TCP 同期アドレスを指定してください。",
    "取消": "キャンセル",
    "取消下载": "選択を解除",
    "只读": "読み取り専用",
    "只读密钥 (RO)": "読み取り専用キー (RO)",
    "只读端覆盖本地改动": "ローカルの変更を上書き (RO)",
    "同步中": "同期中",
    "同步偏好": "環境設定",
    "同步服务运行中": "同期サービス実行中",
    "同步模式：": "同期モード: ",
    "名称": "名前",
    "启用身份关联": "アイデンティティリンクを有効化",
    "告警": "アラート",
    "告警与通知": "アラートと通知",
    "在线": "オンライン",
    "在线对端": "オンラインのピア",
    "地址": "アドレス",
    "复制": "コピー",
    "复制失败，请手动选中复制": "コピーに失敗しました。手動で選択してコピーしてください",
    "复制邀请": "招待をコピー",
    "复制链接": "リンクをコピー",
    "大小": "サイズ",
    "大小 / 进度": "サイズ / 進捗",
    "完整同步": "完全同期",
    "密钥": "キー",
    "密钥与设置": "キーと設定",
    "对端": "ピア",
    "导出日志": "ログをエクスポート",
    "尚未同步": "まだ同期されていません",
    "尚未配置已知主机": "既知のホストが設定されていません",
    "已关联设备": "リンク済みデバイス",
    "已创建或加入的共享": "作成または参加した共有",
    "已加入下载": "ダウンロード対象に選択済み",
    "已发现": "検出済み",
    "已取消选择": "選択解除済み",
    "已复制到剪贴板": "クリップボードにコピーしました",
    "已完成": "完了",
    "已开始接收文件": "ファイルの受信を開始しました",
    "已恢复全局同步": "全体の同期を再開しました",
    "已撤销": "取り消し済み",
    "已断开": "切断済み",
    "已断开 0": "切断済み 0",
    "已断开的共享": "切断済みの共有",
    "已暂停": "一時停止中",
    "已暂停全局同步": "全体の同期を一時停止しました",
    "已更新设备名称": "デバイス名を更新しました",
    "已添加已知主机": "既知のホストを追加しました",
    "已知主机": "既知のホスト",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "既知のホスト（任意、1 行に 1 つの host:port または [IPv6]:port）",
    "已知关联设备地址（可选，每行一个 host:port）": "既知のリンク済みデバイスのアドレス（任意、1 行に 1 つの host:port）",
    "已移除主机": "ホストを削除しました",
    "已移除传输任务": "転送ジョブを削除しました",
    "已解除设备关联": "デバイスのリンクを解除しました",
    "已过期": "有効期限切れ",
    "已连接": "接続済み",
    "带宽限制": "速度制限",
    "开始接收文件": "ファイルを受信",
    "归档保留 30 天": "アーカイブ 30 日",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "アーカイブ保持日数 (sync_trash_ttl、0 で無効化)",
    "归档时间": "アーカイブ日時",
    "归档自动清理已关闭": "アーカイブの自動削除は無効です",
    "当前密钥 (": "現在のキー (",
    "当前管理接口启用了访问保护，请输入": "この管理インターフェースには認証が必要です。このノードに接続するには",
    "待发送的文件或目录绝对路径（每行一个）": "送信するファイルまたはフォルダーの絶対パス（1 行に 1 つ）",
    "待审批": "保留中",
    "待审批请求": "保留中のリクエスト",
    "恢复": "復元",
    "恢复全局同步": "同期を再開",
    "成员权限": "メンバー",
    "所有者": "所有者",
    "我的设备": "マイデバイス",
    "我的设备（M 密钥身份关联）": "マイデバイス（M キーによるアイデンティティリンク）",
    "所有者的 TCP 同步地址（可选）": "所有者の TCP 同期アドレス（任意）",
    "批准为只读": "RO で承認",
    "批准为读写": "RW で承認",
    "拒绝申请": "拒否",
    "接收": "受信",
    "接收关联设备新共享的默认模式": "リンク済みデバイスからの新しい共有のデフォルトモード",
    "接收文件": "ファイルを受信",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "保存先フォルダー（空欄の場合はデフォルトを使用。重複は自動で番号付け）",
    "提供数据": "提供中",
    "搜索": "検索",
    "搜索中": "検索中",
    "搜索文件或目录…": "ファイルまたはフォルダーを検索…",
    "搜索首选项": "環境設定を絞り込む",
    "撤销访问": "取り消し",
    "操作": "操作",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "標準（A/B、SHA-256 G/H）、暗号化（D/E/F）、マスターアイデンティティ（M）共有に対応",
    "改为只读": "RO に設定",
    "改为读写": "RW に設定",
    "改名": "名前を変更",
    "无匹配历史": "一致する履歴はありません",
    "无匹配首选项": "一致する環境設定はありません",
    "无当前告警": "アクティブなアラートはありません",
    "无效": "無効",
    "无未读通知": "未読の通知はありません",
    "文件": "ファイル",
    "文件发送": "ファイルを送信",
    "断开": "切断",
    "断开共享": "共有を切断",
    "新共享默认模式": "新しい共有のデフォルトモード",
    "新建共享": "共有を作成",
    "显示 .rsls 占位符（仅影响占位文件）": ".rsls プレースホルダーを表示（プレースホルダーファイルのみ）",
    "显示名称（可选）": "表示名（任意）",
    "暂停": "一時停止",
    "暂停同步": "同期を一時停止",
    "暂停此共享": "この共有を一時停止",
    "暂无一次性文件传输任务": "ワンタイム転送ジョブはありません",
    "暂无已关联设备记录": "リンク済みデバイスはまだありません",
    "暂无已批准的成员": "承認済みメンバーはいません",
    "暂无已知对端记录": "既知のピアはまだありません",
    "暂无已索引文件": "インデックス済みファイルはありません",
    "暂无归档版本": "アーカイブ済みバージョンはありません",
    "暂无待审批请求": "保留中のリクエストはありません",
    "最近活跃": "最終確認",
    "有效期": "有効期限",
    "本地目录": "ローカルフォルダー",
    "本地目录绝对路径": "ローカルフォルダーの絶対パス",
    "未命名设备": "名前未設定のデバイス",
    "未知设备": "不明なデバイス",
    "标为已读": "既読にする",
    "永不过期": "有効期限なし",
    "没有匹配的共享目录": "一致する共有はありません",
    "活跃共享": "アクティブな共有",
    "浏览器链接": "ブラウザリンク",
    "浏览器分享链接": "ブラウザ共有リンク",
    "添加主机": "ホストを追加",
    "添加共享目录": "共有を追加",
    "点击复制节点 Peer ID": "クリックして Peer ID をコピー",
    "状态": "ステータス",
    "状态与诊断": "診断",
    "生成一次性发送链接": "ワンタイム送信リンクを作成",
    "生成只读链接": "RO リンクを作成",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "有効期限付きワンタイム読み取り専用リンクを生成し、検証済みで配信します",
    "生成读写链接": "RW リンクを作成",
    "生成邀请": "招待を作成",
    "申请加入": "参加を申請",
    "申请已拒绝": "拒否済み",
    "留空则使用目录名": "空欄の場合はフォルダー名を使用",
    "留空自动使用文件名": "空欄の場合はファイル名を使用",
    "监听与网络": "リスナーとネットワーク",
    "目录": "フォルダー",
    "确认告警": "確認",
    "磁盘读写速率曲线": "ディスク I/O グラフ",
    "离线": "オフライン",
    "移除": "削除",
    "符号链接": "シンボリックリンク",
    "等待提交": "待機中",
    "筛选": "絞り込み",
    "筛选名称、路径或类型…": "名前、パス、または種類で絞り込む…",
    "管理": "管理",
    "类型": "種類",
    "粘贴 M 开头的 33 字符主密钥": "33 文字の M マスターキーを貼り付け",
    "粘贴共享密钥或文件夹链接": "共有キーまたはフォルダーリンクを貼り付け",
    "粘贴发送方生成的 rslsync://... 链接": "送信者の rslsync://... リンクを貼り付け",
    "系统": "システム",
    "级别": "レベル",
    "节点": "ノード",
    "节点概览": "ノードの概要",
    "节点设置": "ノード設定",
    "节点设置已保存": "ノード設定を保存しました",
    "角色": "役割",
    "解析预览": "プレビュー",
    "解除关联": "リンクを解除",
    "警告": "警告",
    "设备": "デバイス",
    "设备 ID": "デバイス ID",
    "设备名称": "デバイス名",
    "设置": "設定",
    "请先粘贴分享链接": "まず共有リンクを貼り付けてください",
    "请粘贴共享密钥或链接": "共有キーまたはリンクを貼り付けてください",
    "请粘贴分享链接": "共有リンクを貼り付けてください",
    "请输入 M 密钥": "M キーを入力してください",
    "请输入合法的 [IPv6]:port": "有効な [IPv6]:port を入力してください",
    "请输入合法的 host:port": "有効な host:port を入力してください",
    "请输入至少一个文件或目录路径": "ファイルまたはフォルダーのパスを少なくとも 1 つ入力してください",
    "读写": "読み書き",
    "路径": "パス",
    "身份主共享已启用": "マスターアイデンティティ共有が有効です",
    "身份名称": "アイデンティティ名",
    "身份名称与状态": "アイデンティティ名とステータス",
    "输入 M 密钥关联设备": "M キーでデバイスをリンク",
    "运行中": "実行中",
    "还没有共享目录": "共有はまだありません",
    "还没有采样数据": "サンプルはまだありません",
    "还没有高级共享": "高度な共有はまだありません",
    "连接": "接続",
    "连接目录": "フォルダーを接続",
    "进度": "進捗",
    "选择性": "選択的",
    "选择性同步": "選択的同期",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "選択的同期を有効にするとダウンロード済みファイルが保持されます。無効にすると利用可能なすべてのファイルがダウンロードされます。",
    "通过密钥或链接加入": "キーまたはリンクで参加",
    "采样中": "サンプリング中",
    "重扫": "再スキャン",
    "重置": "リセット",
    "重置会话统计": "セッション統計をリセット",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "招待ではアクセスの申請のみが可能です。所有者の承認後、メンバーはファイルを同期できます。",
    "邀请链接": "招待リンク",
    "链接有效期 (TTL)": "リンク TTL",
    "链接附带的直连地址（可选，每行一个 host:port）": "リンクに埋め込まれた直接アドレス（任意、1 行に 1 つの host:port）",
    "错误": "エラー",
    "需要 API Key 认证": "API Key が必要です",
    "需要认证": "認証が必要です",
    "隧道压缩: 关闭": "圧縮: オフ",
    "额外已知发送端地址（可选，每行一个 host:port）": "追加の既知の送信者アドレス（任意、1 行に 1 つの host:port）",
    "高级共享": "高度な共有",
    "高级共享列表": "高度な共有の一覧",
    "高级首选项": "高度な環境設定",
    "默认同步模式已保存": "デフォルトの同期モードを保存しました",
    "默认存储目录": "デフォルトの保存フォルダー",
    "默认模式": "デフォルトモード",
    "(已断开)": "(切断済み)",
    "(未挂载本地目录)": "(ローカルフォルダーなし)",
    "(正在同步身份…)": "(アイデンティティを同期中…)",
    " (本机)": " (このデバイス)",
  };

  const I18N_JA_PATTERNS = [
    [/^已断开 (\d+)$/, "切断済み $1"],
    [/^归档保留 (\d+) 天$/, "アーカイブ $1 日"],
    [/^在线对端: (\d+)$/, "オンラインのピア: $1"],
    [/^最近同步: 尚未同步$/, "最終同期: まだ同期されていません"],
    [/^最近同步: (.+)$/, "最終同期: $1"],
    [/^流压缩: 开启$/, "圧縮: オン"],
    [/^流压缩: 关闭$/, "圧縮: オフ"],
    [/流压缩: 开启/g, "圧縮: オン"],
    [/流压缩: 关闭/g, "圧縮: オフ"],
    [/\((\d+) 节点\)/g, "($1 ノード)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2 ノード)"],
    [/^映射 :(\d+)/, "マッピング済み :$1"],
    [/^错误: (.+)$/, "エラー: $1"],
    [/^加载失败: (.+)$/, "読み込みに失敗しました: $1"],
    [/^加载文件传输任务失败: (.+)$/, "転送ジョブの読み込みに失敗しました: $1"],
    [/^加载设备关联状态失败: (.+)$/, "リンク済みデバイスの読み込みに失敗しました: $1"],
    [/^读取对端失败: (.+)$/, "ピアの読み込みに失敗しました: $1"],
    [/^读取详情失败: (.+)$/, "詳細の読み込みに失敗しました: $1"],
    [/^解析失败: (.+)$/, "解析に失敗しました: $1"],
    [/^默认接收目录: (.+)$/, "デフォルトの受信フォルダー: $1"],
    [/^已恢复: (.+)$/, "復元しました: $1"],
    [/^已暂停: (.+)$/, "一時停止しました: $1"],
    [/^已触发重扫: (.+)$/, "再スキャンを開始しました: $1"],
    [/^已连接目录: (.+)$/, "フォルダーを接続しました: $1"],
    [/^已添加共享: (.+)$/, "共有を追加しました: $1"],
    [/^已断开共享: (.+)$/, "共有を切断しました: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "リンク済みデバイスから削除しました: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "$1 キーは $2 文字である必要があります（現在 $3）"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "セッション開始: $1; 完了したトンネル: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU（青）: $1; ディスク使用量（緑）: $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "ディスク読み取り（青）: $1; 書き込み（オレンジ）: $2"],
    [/^已确认 · /, "確認済み · "],
    [/^告警 · /, "アラート · "],
  ];

  const I18N_KO = {
    "+ 添加共享": "+ 공유 추가",
    "+ 添加第一个共享": "+ 첫 공유 추가",
    "0 — 已断开": "0 — 연결 끊김",
    "0 — 已断开（手动连接目录）": "0 — 연결 끊김(폴더 수동 연결)",
    "0 — 默认顺序": "0 — 기본 순서",
    "1 — 小文件优先": "1 — 작은 파일 먼저",
    "1 — 选择性同步": "1 — 선택적 동기화",
    "1 天": "1일",
    "1 小时": "1시간",
    "2 — 全量同步": "2 — 전체 동기화",
    "2 — 大文件优先": "2 — 큰 파일 먼저",
    "3 — 较旧修改优先": "3 — 오래전에 수정된 파일 먼저",
    "3 天（默认）": "3일(기본값)",
    "4 — 最新修改优先": "4 — 최근에 수정된 파일 먼저",
    "7 天": "7일",
    "A / B — 经典标准共享（v2，33 字符）": "A / B — 클래식 표준 공유(v2, 33자)",
    "A · 标准读写": "A · 표준 RW",
    "B · 标准只读": "B · 표준 RO",
    "CPU 与磁盘（最近 15 分钟）": "CPU 및 디스크(최근 15분)",
    "CPU 和磁盘占用曲线": "CPU 및 디스크 사용량 그래프",
    "D / E / F — 加密共享（v3，默认，支持 F 密文副本）": "D / E / F — 암호화 공유(v3, 기본값, F 복제본 지원)",
    "D · 加密读写": "D · 암호화 RW",
    "DHT 分布式发现": "DHT 탐색",
    "E · 加密只读": "E · 암호화 RO",
    "F · 零知识密文": "F · 암호문 복제본",
    "G / H — SHA-256 标准共享（v4，53 字符）": "G / H — SHA-256 표준 공유(v4, 53자)",
    "G · SHA-256 读写": "G · SHA-256 RW",
    "H · SHA-256 只读": "H · SHA-256 RO",
    "LAN 局域网发现": "LAN 탐색",
    "M 主密钥（用于关联其他设备）": "M 마스터 키(기기 연결용)",
    "M 密钥（33 字符）": "M 키(33자)",
    "M · 身份主密钥": "M · 마스터 신원 키",
    "Relay 中继": "Relay 중계",
    "Relay 中继回退": "Relay 중계 폴백",
    "Tracker 发现": "Tracker 탐색",
    "host:port 或 [IPv6]:port": "host:port 또는 [IPv6]:port",
    "一次性分享链接（只读密钥 · 过期或源文件改动自动失效）": "일회성 공유 링크(RO · 만료 또는 원본 변경 시 무효화)",
    "一次性文件发送 / 接收": "일회성 파일 전송 / 수신",
    "一次性发送任务已创建": "일회성 전송 작업이 생성되었습니다",
    "上传限速 (KiB/s，0 或 -1 不限)": "업로드 제한(KiB/s, 0 또는 -1은 무제한)",
    "下载": "다운로드",
    "下载限速 (KiB/s，0 或 -1 不限)": "다운로드 제한(KiB/s, 0 또는 -1은 무제한)",
    "不可用": "사용 불가",
    "不支持的密钥前缀": "지원되지 않는 키 접두사",
    "不限": "무제한",
    "仅保留配置与密钥，未挂载本地目录": "구성과 키만 있음; 로컬 폴더가 마운트되지 않음",
    "从所有关联设备移除": "내 기기에서 제거",
    "以连接节点。": "이 노드에 연결하기 위해.",
    "任务名称（可选）": "작업 이름(선택 사항)",
    "传输": "전송",
    "传输任务 (": "전송 작업(",
    "传输中": "전송 중",
    "传输优先级": "전송 우선순위",
    "使用 M 主密钥在多台设备间同步身份与共享目录": "M 마스터 키를 사용해 기기 간 신원과 공유 동기화",
    "使用已知主机": "알려진 호스트 사용",
    "使用邀请加入": "초대로 참여",
    "例如 My Sync Identity": "예: My Sync Identity",
    "供接收端直连的地址（可选，每行一个 IP:端口）": "수신자 직접 연결 주소(선택 사항, 한 줄에 IP:port 하나)",
    "保存": "저장",
    "保存偏好": "환경 설정 저장",
    "保存设置": "설정 저장",
    "信息": "정보",
    "偏好设置已保存": "환경 설정이 저장되었습니다",
    "允许非空目录 (force)": "비어 있지 않은 폴더 허용(force)",
    "全局已暂停": "전체 일시 중지됨",
    "全部": "전체",
    "全量": "전체",
    "共享": "공유",
    "共享密钥或链接": "공유 키 또는 링크",
    "共享模式": "공유 모드",
    "共享目录": "공유 폴더",
    "共享详情": "공유 세부 정보",
    "关闭": "닫기",
    "分享链接": "공유 링크",
    "分享链接（rslsync:// 或 btsync://）": "공유 링크(rslsync:// 또는 btsync://)",
    "切换主题": "테마 전환",
    "切换浅色/深色主题": "라이트/다크 테마 전환",
    "创建一个新的 G/H、A/B 或加密 D/E/F 共享，或使用已有密钥加入同步。": "새 G/H, A/B 또는 암호화 D/E/F 공유를 만들거나 기존 키로 참여하세요.",
    "创建并添加": "생성 및 추가",
    "创建新身份 (生成 M 密钥)": "새 신원 생성(M 키 생성)",
    "创建高级共享": "고급 공유 생성",
    "删除 24 小时前的日志": "24시간 지난 로그 삭제",
    "删除/替换时归档": "삭제/교체 시 보관",
    "刷新": "새로 고침",
    "刷新任务": "작업 새로 고침",
    "刷新列表": "목록 새로 고침",
    "刷新状态": "상태 새로 고침",
    "加入时使用空目录。地址留空时通过局域网或已配置的 Tracker 查找所有者。手填时使用同步地址，不是 Web UI 地址；IPv6 地址请加方括号。": "참여할 때는 빈 폴더를 사용하세요. 주소를 비워 두면 LAN 또는 구성된 Tracker를 통해 소유자를 찾습니다. 직접 입력할 때는 Web UI 주소가 아닌 동기화 주소를 입력하세요. IPv6 주소는 대괄호로 감싸세요.",
    "加密副本密钥 (F · 零知识密文)": "암호화 복제본 키(F · 암호문)",
    "原因": "사유",
    "历史": "기록",
    "历史归档": "보관함",
    "发送": "보내기",
    "发送文件": "파일 보내기",
    "发送邀请即可申请加入。若无法自动发现，可另外提供成员可访问的 TCP 同步地址。": "초대를 보내 액세스를 요청하세요. 자동 탐색이 불가능하면 연결 가능한 TCP 동기화 주소를 제공하세요.",
    "取消": "취소",
    "取消下载": "선택 해제",
    "只读": "읽기 전용",
    "只读密钥 (RO)": "읽기 전용 키(RO)",
    "只读端覆盖本地改动": "로컬 변경 사항 덮어쓰기(RO)",
    "同步中": "동기화 중",
    "同步偏好": "환경 설정",
    "同步服务运行中": "동기화 서비스 실행 중",
    "同步模式：": "동기화 모드: ",
    "名称": "이름",
    "启用身份关联": "신원 연결 활성화",
    "告警": "경보",
    "告警与通知": "경보 및 알림",
    "在线": "온라인",
    "在线对端": "온라인 피어",
    "地址": "주소",
    "复制": "복사",
    "复制失败，请手动选中复制": "복사에 실패했습니다. 직접 선택해 복사하세요",
    "复制邀请": "초대 복사",
    "复制链接": "링크 복사",
    "大小": "크기",
    "大小 / 进度": "크기 / 진행률",
    "完整同步": "전체 동기화",
    "密钥": "키",
    "密钥与设置": "키 및 설정",
    "对端": "피어",
    "导出日志": "로그 내보내기",
    "尚未同步": "아직 동기화되지 않음",
    "尚未配置已知主机": "구성된 알려진 호스트 없음",
    "已关联设备": "연결된 기기",
    "已创建或加入的共享": "생성했거나 참여한 공유",
    "已加入下载": "다운로드로 선택됨",
    "已发现": "발견됨",
    "已取消选择": "선택 해제됨",
    "已复制到剪贴板": "클립보드에 복사됨",
    "已完成": "완료됨",
    "已开始接收文件": "파일 수신 시작됨",
    "已恢复全局同步": "전체 동기화 재개됨",
    "已撤销": "철회됨",
    "已断开": "연결 끊김",
    "已断开 0": "연결 끊김 0",
    "已断开的共享": "연결 끊긴 공유",
    "已暂停": "일시 중지됨",
    "已暂停全局同步": "전체 동기화 일시 중지됨",
    "已更新设备名称": "기기 이름이 업데이트되었습니다",
    "已添加已知主机": "알려진 호스트가 추가되었습니다",
    "已知主机": "알려진 호스트",
    "已知主机（可选，每行一个 host:port 或 [IPv6]:port）": "알려진 호스트(선택 사항, 한 줄에 host:port 또는 [IPv6]:port 하나)",
    "已知关联设备地址（可选，每行一个 host:port）": "알려진 연결 기기 주소(선택 사항, 한 줄에 host:port 하나)",
    "已移除主机": "호스트가 제거되었습니다",
    "已移除传输任务": "전송 작업이 제거되었습니다",
    "已解除设备关联": "기기 연결 해제됨",
    "已过期": "만료됨",
    "已连接": "연결됨",
    "带宽限制": "속도 제한",
    "开始接收文件": "파일 받기",
    "归档保留 30 天": "30일 보관",
    "归档保留天数 (sync_trash_ttl，0 表示关闭自动清理)": "보관함 보관 기간(일)(sync_trash_ttl, 0이면 비활성화)",
    "归档时间": "보관 일시",
    "归档自动清理已关闭": "보관함 자동 정리 비활성화됨",
    "当前密钥 (": "현재 키(",
    "当前管理接口启用了访问保护，请输入": "이 관리 인터페이스에는 인증이 필요합니다. 다음을 입력하세요",
    "待发送的文件或目录绝对路径（每行一个）": "보낼 파일 또는 폴더의 절대 경로(한 줄에 하나)",
    "待审批": "대기 중",
    "待审批请求": "대기 중인 요청",
    "恢复": "복원",
    "恢复全局同步": "동기화 재개",
    "成员权限": "멤버",
    "所有者": "소유자",
    "我的设备": "내 기기",
    "我的设备（M 密钥身份关联）": "내 기기(M 키 신원 연결)",
    "所有者的 TCP 同步地址（可选）": "소유자 TCP 동기화 주소(선택 사항)",
    "批准为只读": "RO 승인",
    "批准为读写": "RW 승인",
    "拒绝申请": "거부",
    "接收": "받기",
    "接收关联设备新共享的默认模式": "연결된 기기의 새 공유 기본 모드",
    "接收文件": "파일 받기",
    "接收目标目录（留空使用默认接收目录，重名文件自动序号防覆盖）": "대상 폴더(비워 두면 기본값 사용; 중복 파일은 자동으로 번호 지정)",
    "提供数据": "제공 중",
    "搜索": "검색",
    "搜索中": "검색 중",
    "搜索文件或目录…": "파일 또는 폴더 검색…",
    "搜索首选项": "환경 설정 필터링",
    "撤销访问": "철회",
    "操作": "작업",
    "支持标准共享（A/B、SHA-256 G/H）、端到端加密共享（D/E/F）及身份主密钥（M）": "표준(A/B, SHA-256 G/H), 암호화(D/E/F) 및 마스터 신원(M) 공유 지원",
    "改为只读": "RO로 설정",
    "改为读写": "RW로 설정",
    "改名": "이름 변경",
    "无匹配历史": "일치하는 기록 없음",
    "无匹配首选项": "일치하는 환경 설정 없음",
    "无当前告警": "활성 경보 없음",
    "无效": "유효하지 않음",
    "无未读通知": "읽지 않은 알림 없음",
    "文件": "파일",
    "文件发送": "파일 보내기",
    "断开": "연결 끊기",
    "断开共享": "공유 연결 끊기",
    "新共享默认模式": "새 공유 기본 모드",
    "新建共享": "공유 생성",
    "显示 .rsls 占位符（仅影响占位文件）": ".rsls 자리 표시자 표시(자리 표시자 파일에만 적용)",
    "显示名称（可选）": "표시 이름(선택 사항)",
    "暂停": "일시 중지",
    "暂停同步": "동기화 일시 중지",
    "暂停此共享": "이 공유 일시 중지",
    "暂无一次性文件传输任务": "일회성 전송 작업 없음",
    "暂无已关联设备记录": "아직 연결된 기기 없음",
    "暂无已批准的成员": "승인된 멤버 없음",
    "暂无已知对端记录": "아직 알려진 피어 없음",
    "暂无已索引文件": "인덱싱된 파일 없음",
    "暂无归档版本": "보관된 버전 없음",
    "暂无待审批请求": "대기 중인 요청 없음",
    "最近活跃": "마지막 확인",
    "有效期": "만료",
    "本地目录": "로컬 폴더",
    "本地目录绝对路径": "로컬 폴더 절대 경로",
    "未命名设备": "이름 없는 기기",
    "未知设备": "알 수 없는 기기",
    "标为已读": "읽음으로 표시",
    "永不过期": "만료되지 않음",
    "没有匹配的共享目录": "일치하는 공유 없음",
    "活跃共享": "활성 공유",
    "浏览器链接": "브라우저 링크",
    "浏览器分享链接": "브라우저 공유 링크",
    "添加主机": "호스트 추가",
    "添加共享目录": "공유 추가",
    "点击复制节点 Peer ID": "클릭하여 Peer ID 복사",
    "状态": "상태",
    "状态与诊断": "상태 및 진단",
    "生成一次性发送链接": "일회성 전송 링크 생성",
    "生成只读链接": "RO 링크 생성",
    "生成带有效期的一次性只读链接，接收完成后自动校验并安全落盘": "검증된 전달을 제공하는 만료형 일회성 읽기 전용 링크 생성",
    "生成读写链接": "RW 링크 생성",
    "生成邀请": "초대 생성",
    "申请加入": "참여 요청",
    "申请已拒绝": "거부됨",
    "留空则使用目录名": "비워 두면 폴더 이름 사용",
    "留空自动使用文件名": "비워 두면 파일 이름 사용",
    "监听与网络": "리스너 및 네트워크",
    "目录": "폴더",
    "确认告警": "확인",
    "磁盘读写速率曲线": "디스크 읽기/쓰기 그래프",
    "离线": "오프라인",
    "移除": "제거",
    "符号链接": "심볼릭 링크",
    "等待提交": "대기 중",
    "筛选": "필터",
    "筛选名称、路径或类型…": "이름, 경로 또는 유형 필터링…",
    "管理": "관리",
    "类型": "유형",
    "粘贴 M 开头的 33 字符主密钥": "33자 M 마스터 키 붙여넣기",
    "粘贴共享密钥或文件夹链接": "공유 키 또는 폴더 링크 붙여넣기",
    "粘贴发送方生成的 rslsync://... 链接": "보낸 사람의 rslsync://... 링크 붙여넣기",
    "系统": "시스템",
    "级别": "수준",
    "节点": "노드",
    "节点概览": "노드 개요",
    "节点设置": "노드 설정",
    "节点设置已保存": "노드 설정이 저장되었습니다",
    "角色": "역할",
    "解析预览": "미리 보기",
    "解除关联": "연결 해제",
    "警告": "경고",
    "设备": "기기",
    "设备 ID": "기기 ID",
    "设备名称": "기기 이름",
    "设置": "설정",
    "请先粘贴分享链接": "먼저 공유 링크를 붙여넣으세요",
    "请粘贴共享密钥或链接": "공유 키 또는 링크를 붙여넣으세요",
    "请粘贴分享链接": "공유 링크를 붙여넣으세요",
    "请输入 M 密钥": "M 키를 입력하세요",
    "请输入合法的 [IPv6]:port": "유효한 [IPv6]:port를 입력하세요",
    "请输入合法的 host:port": "유효한 host:port를 입력하세요",
    "请输入至少一个文件或目录路径": "파일 또는 폴더 경로를 하나 이상 입력하세요",
    "读写": "읽기/쓰기",
    "路径": "경로",
    "身份主共享已启用": "마스터 신원 공유 활성화됨",
    "身份名称": "신원 이름",
    "身份名称与状态": "신원 이름 및 상태",
    "输入 M 密钥关联设备": "M 키로 기기 연결",
    "运行中": "실행 중",
    "还没有共享目录": "아직 공유 없음",
    "还没有采样数据": "아직 샘플 없음",
    "还没有高级共享": "아직 고급 공유 없음",
    "连接": "연결",
    "连接目录": "폴더 연결",
    "进度": "진행률",
    "选择性": "선택적",
    "选择性同步": "선택적 동기화",
    "启用选择性同步会保留已下载的文件；关闭后将下载全部可用文件。": "선택적 동기화를 활성화하면 다운로드한 파일이 유지되고, 비활성화하면 사용 가능한 모든 파일을 다운로드합니다.",
    "通过密钥或链接加入": "키 또는 링크로 참여",
    "采样中": "샘플링 중",
    "重扫": "다시 검사",
    "重置": "재설정",
    "重置会话统计": "세션 통계 재설정",
    "邀请只允许申请访问。所有者审批后，成员才能同步文件。": "초대는 액세스 요청만 허용합니다. 소유자가 승인한 후 멤버가 동기화할 수 있습니다.",
    "邀请链接": "초대 링크",
    "链接有效期 (TTL)": "링크 TTL",
    "链接附带的直连地址（可选，每行一个 host:port）": "링크에 포함된 직접 연결 주소(선택 사항, 한 줄에 host:port 하나)",
    "错误": "오류",
    "需要 API Key 认证": "API 키 필요",
    "需要认证": "인증 필요",
    "隧道压缩: 关闭": "압축: 끔",
    "额外已知发送端地址（可选，每行一个 host:port）": "추가 알려진 보낸 사람 주소(선택 사항, 한 줄에 host:port 하나)",
    "高级共享": "고급 공유",
    "高级共享列表": "고급 공유 목록",
    "高级首选项": "고급 환경 설정",
    "默认同步模式已保存": "기본 동기화 모드가 저장되었습니다",
    "默认存储目录": "기본 저장 폴더",
    "默认模式": "기본 모드",
    "(已断开)": "(연결 끊김)",
    "(未挂载本地目录)": "(로컬 폴더 없음)",
    "(正在同步身份…)": "(신원 동기화 중…)",
    " (本机)": " (이 기기)",
  };

  const I18N_KO_PATTERNS = [
    [/^已断开 (\d+)$/, "연결 끊김 $1"],
    [/^归档保留 (\d+) 天$/, "$1일 보관"],
    [/^在线对端: (\d+)$/, "온라인 피어: $1"],
    [/^最近同步: 尚未同步$/, "마지막 동기화: 아직 없음"],
    [/^最近同步: (.+)$/, "마지막 동기화: $1"],
    [/^流压缩: 开启$/, "압축: 켬"],
    [/^流压缩: 关闭$/, "압축: 끔"],
    [/流压缩: 开启/g, "압축: 켬"],
    [/流压缩: 关闭/g, "압축: 끔"],
    [/\((\d+) 节点\)/g, "($1개 노드)"],
    [/^DHT :(\d+) \((\d+) 节点\)$/, "DHT :$1 ($2개 노드)"],
    [/^映射 :(\d+)/, "매핑됨 :$1"],
    [/^错误: (.+)$/, "오류: $1"],
    [/^加载失败: (.+)$/, "로드 실패: $1"],
    [/^加载文件传输任务失败: (.+)$/, "전송 작업을 불러오지 못했습니다: $1"],
    [/^加载设备关联状态失败: (.+)$/, "연결된 기기를 불러오지 못했습니다: $1"],
    [/^读取对端失败: (.+)$/, "피어를 불러오지 못했습니다: $1"],
    [/^读取详情失败: (.+)$/, "세부 정보를 불러오지 못했습니다: $1"],
    [/^解析失败: (.+)$/, "구문 분석 실패: $1"],
    [/^默认接收目录: (.+)$/, "기본 수신 폴더: $1"],
    [/^已恢复: (.+)$/, "복원됨: $1"],
    [/^已暂停: (.+)$/, "일시 중지됨: $1"],
    [/^已触发重扫: (.+)$/, "다시 검사 시작됨: $1"],
    [/^已连接目录: (.+)$/, "연결된 폴더: $1"],
    [/^已添加共享: (.+)$/, "공유 추가됨: $1"],
    [/^已断开共享: (.+)$/, "공유 연결 끊김: $1"],
    [/^已从关联设备的同步列表移除：(.+)$/, "연결된 기기에서 제거됨: $1"],
    [/^([A-Z]) 密钥应为 (\d+) 字符（当前 (\d+)）$/, "$1 키는 $2자여야 합니다(현재 $3자)"],
    [/^会话统计起点：(.+)；已结束的同步隧道：(\d+)$/, "세션 시작: $1; 완료된 터널: $2"],
    [/^CPU（蓝）：(.+)；磁盘占用（绿）：(.+)$/, "CPU(파랑): $1; 디스크 사용량(초록): $2"],
    [/^磁盘读取（蓝）：(.+)；写入（橙）：(.+)$/, "디스크 읽기(파랑): $1; 쓰기(주황): $2"],
    [/^已确认 · /, "확인됨 · "],
    [/^告警 · /, "경보 · "],
  ];

  // Per-language tables keyed by BCP 47 tag. zh-CN is the source language
  // and needs no table; every other language translates from the Chinese
  // source strings above.
  const I18N = {
    "en": { dict: I18N_EN, patterns: I18N_EN_PATTERNS },
    "zh-TW": { dict: I18N_ZH_TW, patterns: I18N_ZH_TW_PATTERNS },
    "es": { dict: I18N_ES, patterns: I18N_ES_PATTERNS },
    "fr": { dict: I18N_FR, patterns: I18N_FR_PATTERNS },
    "de": { dict: I18N_DE, patterns: I18N_DE_PATTERNS },
    "pt": { dict: I18N_PT, patterns: I18N_PT_PATTERNS },
    "it": { dict: I18N_IT, patterns: I18N_IT_PATTERNS },
    "ja": { dict: I18N_JA, patterns: I18N_JA_PATTERNS },
    "ko": { dict: I18N_KO, patterns: I18N_KO_PATTERNS },
  };
  const SUPPORTED_LANGS = ["zh-CN", ...Object.keys(I18N)];

  function detectLanguage() {
    const nav = (navigator.language || "").toLowerCase();
    if (/^zh-(tw|hk|mo|hant)/.test(nav)) return "zh-TW";
    if (nav.startsWith("zh")) return "zh-CN";
    for (const lang of ["en", "es", "fr", "de", "pt", "it", "ja", "ko"]) {
      if (nav.startsWith(lang)) return lang;
    }
    return "en";
  }

  const savedLang = (() => {
    try { return localStorage.getItem(LANG_KEY); } catch { return null; }
  })();
  let currentLang = SUPPORTED_LANGS.includes(savedLang) ? savedLang : detectLanguage();
  // origText/origAttrs remember, per node/attribute, the Chinese source
  // string and the language it was last translated into, so switching
  // between two non-Chinese languages (or back to zh-CN) restores the
  // source first instead of translating a translation.
  const origText = new WeakMap();
  const origAttrs = new WeakMap();
  const I18N_ATTRS = ["placeholder", "title", "aria-label"];
  let translating = false;

  function tr(text, lang = currentLang) {
    const table = I18N[lang];
    if (!table || typeof text !== "string" || !text) return text;
    if (Object.prototype.hasOwnProperty.call(table.dict, text)) return table.dict[text];
    const trimmed = text.trim();
    if (trimmed && Object.prototype.hasOwnProperty.call(table.dict, trimmed)) {
      return text.replace(trimmed, table.dict[trimmed]);
    }
    // Apply every pattern: some labels join several translated fragments
    // into one text node (e.g. "DHT :36481 (0 节点) · 流压缩: 关闭").
    let out = trimmed;
    for (const [pattern, replacement] of table.patterns) {
      out = out.replace(pattern, replacement);
    }
    return out === trimmed ? text : text.replace(trimmed, out);
  }

  function translateTextNode(node) {
    const parent = node.parentElement;
    if (!parent || parent.tagName === "SCRIPT" || parent.tagName === "STYLE" ||
        parent.tagName === "CODE" || parent.tagName === "PRE" || parent.tagName === "TEXTAREA") {
      return;
    }
    const raw = node.nodeValue;
    if (!raw || !raw.trim()) return;
    const prev = origText.get(node);
    const source = prev !== undefined && raw === tr(prev.source, prev.lang) ? prev.source : raw;
    if (currentLang !== "zh-CN") {
      const next = tr(source);
      if (next !== source) {
        origText.set(node, { source, lang: currentLang });
        if (node.nodeValue !== next) node.nodeValue = next;
      } else if (prev !== undefined && source === prev.source) {
        // No translation in this language; show the source string.
        if (node.nodeValue !== source) node.nodeValue = source;
        origText.delete(node);
      }
    } else if (prev !== undefined) {
      if (node.nodeValue !== prev.source) node.nodeValue = prev.source;
      origText.delete(node);
    }
  }

  function translateAttrs(el) {
    if (!el || el.nodeType !== 1 || el.id === "lang-select") return;
    let map = origAttrs.get(el);
    for (const attr of I18N_ATTRS) {
      if (!el.hasAttribute(attr)) continue;
      const cur = el.getAttribute(attr);
      const prev = map ? map[attr] : undefined;
      const source = prev !== undefined && cur === tr(prev.source, prev.lang) ? prev.source : cur;
      if (currentLang !== "zh-CN") {
        const next = tr(source);
        if (next !== source) {
          if (!map) { map = {}; origAttrs.set(el, map); }
          map[attr] = { source, lang: currentLang };
          if (cur !== next) el.setAttribute(attr, next);
        } else if (prev !== undefined && source === prev.source) {
          if (cur !== source) el.setAttribute(attr, source);
          delete map[attr];
        }
      } else if (prev !== undefined) {
        if (cur !== prev.source) el.setAttribute(attr, prev.source);
        delete map[attr];
      }
    }
  }

  function applyLanguageTree(root) {
    if (translating || !root) return;
    translating = true;
    try {
      if (root.nodeType === 3) {
        translateTextNode(root);
        return;
      }
      if (root.nodeType === 1) translateAttrs(root);
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walker.nextNode())) {
        if (node.nodeType === 3) translateTextNode(node);
        else if (node.nodeType === 1) translateAttrs(node);
      }
    } finally {
      translating = false;
    }
  }

  function setLanguage(lang) {
    currentLang = SUPPORTED_LANGS.includes(lang) ? lang : "en";
    document.documentElement.lang = currentLang;
    try { localStorage.setItem(LANG_KEY, currentLang); } catch {}
    const sel = $("lang-select");
    if (sel && sel.value !== currentLang) sel.value = currentLang;
    applyLanguageTree(document.body);
  }

  const savedTheme = localStorage.getItem("rustle_sync_theme");
  if (savedTheme === "dark" || savedTheme === "light") {
    document.documentElement.dataset.theme = savedTheme;
  }

  const langSelect = $("lang-select");
  if (langSelect) {
    langSelect.value = currentLang;
    langSelect.addEventListener("change", (ev) => setLanguage(ev.target.value));
  }
  const i18nObserver = new MutationObserver((mutations) => {
    if (translating || currentLang === "zh-CN") return;
    for (const m of mutations) {
      if (m.type === "characterData") {
        applyLanguageTree(m.target);
      } else if (m.type === "childList") {
        for (const added of m.addedNodes) applyLanguageTree(added);
      } else if (m.type === "attributes") {
        translateAttrs(m.target);
      }
    }
  });
  i18nObserver.observe(document.body, {
    childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: I18N_ATTRS,
  });
  setLanguage(currentLang);

  bindEvents();
  bindDiagnostics();
  bindAdvanced();
  refreshAll();
  state.pollTimer = setInterval(() => {
    if (!document.hidden && $("modal-auth").classList.contains("hidden")) {
      refreshAll(true);
      refreshPeers();
    }
  }, 5000);
})();
