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
        const suggested = state.settings && state.settings.folders_storage_path
          ? `${state.settings.folders_storage_path}/${folder.name || folder.id}`
          : "";
        const target = window.prompt(`为 “${folder.name || folder.id}” 输入本地目录绝对路径：`, suggested);
        if (!target || !target.trim()) return;
        try {
          await api("PATCH", `/api/v2/folders/${encodeURIComponent(folder.id)}`, { path: target.trim() });
          toast(`已连接目录: ${folder.name}`);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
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

  function bindDiagnostics() {
    $("btn-diagnostics").addEventListener("click", async () => {
      openModal("modal-diagnostics");
      const generation = ++diagnosticGeneration;
      await requestDiagnosticRefresh();
      if (!$("diagnostics-error").textContent) watchDiagnostics(generation);
    });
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

    const openAdd = () => {
      $("form-add-folder").reset();
      $("add-force").checked = true;
      $("add-lan").checked = true;
      if (state.settings && state.settings.folders_storage_path) {
        $("add-path").placeholder = `${state.settings.folders_storage_path}/my-share`;
      }
      setAddMode("create");
      openModal("modal-add");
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

  const savedLang = (() => {
    try { return localStorage.getItem(LANG_KEY); } catch { return null; }
  })();
  let currentLang = savedLang === "en" || savedLang === "zh-CN"
    ? savedLang
    : ((navigator.language || "").toLowerCase().startsWith("en") ? "en" : "zh-CN");
  const origText = new WeakMap();
  const origAttrs = new WeakMap();
  const I18N_ATTRS = ["placeholder", "title", "aria-label"];
  let translating = false;

  function tr(text) {
    if (currentLang !== "en" || typeof text !== "string" || !text) return text;
    if (Object.prototype.hasOwnProperty.call(I18N_EN, text)) return I18N_EN[text];
    const trimmed = text.trim();
    if (trimmed && Object.prototype.hasOwnProperty.call(I18N_EN, trimmed)) {
      return text.replace(trimmed, I18N_EN[trimmed]);
    }
    // Apply every pattern: some labels join several translated fragments
    // into one text node (e.g. "DHT :36481 (0 节点) · 流压缩: 关闭").
    let out = trimmed;
    for (const [pattern, replacement] of I18N_EN_PATTERNS) {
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
    const source = prev !== undefined && raw === tr(prev) ? prev : raw;
    if (currentLang === "en") {
      const next = tr(source);
      if (next !== source) {
        origText.set(node, source);
        if (node.nodeValue !== next) node.nodeValue = next;
      }
    } else if (prev !== undefined) {
      if (node.nodeValue !== prev) node.nodeValue = prev;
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
      const source = prev !== undefined && cur === tr(prev) ? prev : cur;
      if (currentLang === "en") {
        const next = tr(source);
        if (next !== source) {
          if (!map) { map = {}; origAttrs.set(el, map); }
          map[attr] = source;
          if (cur !== next) el.setAttribute(attr, next);
        }
      } else if (prev !== undefined) {
        if (cur !== prev) el.setAttribute(attr, prev);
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
    currentLang = lang === "en" ? "en" : "zh-CN";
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
    if (translating || currentLang !== "en") return;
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
