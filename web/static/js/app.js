/* FW — Interactive Console Controller */

(() => {
  const BUILTIN_CHAINS = {
    filter: ["INPUT", "FORWARD", "OUTPUT"],
    nat: ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
    mangle: ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
  };

  const VIEW_TITLES = {
    overview: "Control Center",
    traffic: "Tráfego WAN & Placas (PRTG)",
    zones: "Portas & Dual-WAN",
    vlans: "VLANs (802.1Q)",
    dhcp: "Servidor DHCP",
    hosts: "Monitor de Hosts",
    capture: "Captura de Pacotes",
    qos: "QoS & Controle de Banda",
    ips: "Segurança & IPS",
    ids: "Suricata IDS/IPS & SIEM",
    ngfw: "NGFW 4 Camadas",
    access: "Proxy, Portal Cativo & Filtro Web",
    proxy: "Proxy, Portal Cativo & Filtro Web",
    vpn: "VPN WireGuard",
    objects: "Objetos & Aliases",
    rules: "Regras & Políticas",
    nat: "NAT & Port Forwarding",
    presets: "Templates de Segurança",
    system: "Sistema & Alertas",
    packages: "Pacotes & Módulos",
    network: "Rede & Conexões",
    backup: "Backup & Snapshots",
    audit: "Auditoria",
  };

  const state = {
    authenticated: false,
    user: null,
    currentView: "overview",
    currentTable: "filter",
    ruleTargetFilter: "ALL",
    interfaces: [],
    tableCache: {},
    connections: [],
    hosts: [],
    hostsTraffic: null,
    hostsPollTimer: null,
    trafficData: null,
    trafficWindow: 300,
    trafficSelected: "__wan_total__",
    trafficHoverIdx: null,
    trafficPollTimer: null,
    overviewWanTimer: null,
    accessData: null,
    proxyData: null,
    proxyLogs: [],
    proxyLogsTimer: null,
    webTab: "mode",
    logFilter: "all",
    rollbackInterval: null,
    rollbackExpiresAt: null,
    pbrRules: [],
    ipsData: null,
    idsData: null,
    idsTab: "engine",
    idsAlertsTimer: null,
    ngfwData: null,
    ngfwTab: "l7",
    packagesData: null,
    pkgCategory: "ALL",
    pkgSearch: "",
    pkgJobTimer: null,
    qosData: null,
    vpnData: null,
    currentVpnConf: { name: "peer", text: "" },
    sysHours: 1,
    cmdkActiveIdx: 0,
    cmdkItems: [],
    lastCaptureRaw: "",
    objectsList: [],
  };

  // --- Helpers ---

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
    return `${(n / 1024 ** 3).toFixed(2)} GB`;
  }

  function formatBitsPerSec(bitsPerSec) {
    const bps = Number(bitsPerSec || 0);
    if (bps <= 0) return "0 bps";
    if (bps < 1000) return `${Math.round(bps)} bps`;
    if (bps < 1_000_000) return `${(bps / 1000).toFixed(1)} Kbps`;
    if (bps < 1_000_000_000) return `${(bps / 1_000_000).toFixed(2)} Mbps`;
    return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  }

  function formatSpeed(bytesPerSec) {
    return formatBitsPerSec(Number(bytesPerSec || 0) * 8);
  }

  function formatShortTime(tsSec) {
    const d = new Date(Number(tsSec || 0) * 1000);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toTimeString().slice(0, 8);
  }

  function targetBadgeClass(target) {
    const t = String(target || "").toUpperCase();
    if (t === "ACCEPT") return "badge-accept";
    if (t === "DROP") return "badge-drop";
    if (t === "REJECT") return "badge-reject";
    if (t === "MASQUERADE" || t === "DNAT" || t === "SNAT") return "badge-nat";
    return "badge-neutral";
  }

  function isSafeMode() {
    return Boolean($("safe-mode-toggle")?.checked);
  }

  function toast(message, type = "info") {
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    });

    if (res.status === 401 && path !== "/api/auth/login") {
      showLogin();
      throw new Error("Sessão expirada. Faça login novamente.");
    }

    const contentType = res.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await res.json() : await res.text();
    if (!res.ok) {
      const detail = typeof data === "object" && data?.detail ? data.detail : JSON.stringify(data);
      throw new Error(Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : String(detail));
    }
    return data;
  }

  // --- Auth & Shell Visibility ---

  function stopLivePolling() {
    if (state.hostsPollTimer) {
      clearInterval(state.hostsPollTimer);
      state.hostsPollTimer = null;
    }
    if (state.trafficPollTimer) {
      clearInterval(state.trafficPollTimer);
      state.trafficPollTimer = null;
    }
    if (state.overviewWanTimer) {
      clearInterval(state.overviewWanTimer);
      state.overviewWanTimer = null;
    }
    if (state.proxyLogsTimer) {
      clearInterval(state.proxyLogsTimer);
      state.proxyLogsTimer = null;
    }
    if (state.idsAlertsTimer) {
      clearInterval(state.idsAlertsTimer);
      state.idsAlertsTimer = null;
    }
    if (state.pkgJobTimer) {
      clearInterval(state.pkgJobTimer);
      state.pkgJobTimer = null;
    }
  }

  function syncHostsPolling() {
    stopLivePolling();
    if (!state.authenticated) return;

    if (state.currentView === "hosts" && $("hosts-live-toggle")?.checked) {
      state.hostsPollTimer = setInterval(() => {
        if (state.authenticated && state.currentView === "hosts" && !document.hidden) {
          renderHostsView(true).catch(() => {});
        }
      }, 5000);
    } else if (state.currentView === "traffic" && $("traffic-live-toggle")?.checked) {
      state.trafficPollTimer = setInterval(() => {
        if (state.authenticated && state.currentView === "traffic" && !document.hidden) {
          renderTrafficView(true).catch(() => {});
        }
      }, 2000);
    } else if (state.currentView === "overview") {
      state.overviewWanTimer = setInterval(() => {
        if (state.authenticated && state.currentView === "overview" && !document.hidden) {
          renderOverviewWanWidget().catch(() => {});
        }
      }, 4000);
    } else if (
      state.currentView === "proxy" &&
      state.webTab === "logs" &&
      $("proxy-logs-live")?.checked
    ) {
      state.proxyLogsTimer = setInterval(() => {
        if (state.authenticated && state.currentView === "proxy" && state.webTab === "logs" && !document.hidden) {
          loadProxyLogs(true).catch(() => {});
        }
      }, 5000);
    } else if (
      state.currentView === "ids" &&
      state.idsTab === "alerts" &&
      $("ids-alerts-live")?.checked
    ) {
      state.idsAlertsTimer = setInterval(() => {
        if (state.authenticated && state.currentView === "ids" && state.idsTab === "alerts" && !document.hidden) {
          loadIdsAlerts().catch(() => {});
        }
      }, 5000);
    }
  }

  function showLogin() {
    state.authenticated = false;
    stopLivePolling();
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    $("login-password").focus();
  }

  function showApp(me) {
    state.authenticated = true;
    state.user = me.username;
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    if (me.using_default_password) {
      $("default-pw-banner").classList.remove("hidden");
    }
    loadView(state.currentView);
    syncHostsPolling();
  }

  async function checkAuth() {
    try {
      const me = await api("/api/auth/me");
      if (me.authenticated) {
        showApp(me);
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  // --- Rollback Banner ---

  function updateRollbackUI(rb) {
    const banner = $("rollback-banner");
    if (state.rollbackInterval) {
      clearInterval(state.rollbackInterval);
      state.rollbackInterval = null;
    }
    if (!rb || !rb.pending) {
      banner.classList.add("hidden");
      return;
    }
    $("rollback-message").textContent = rb.reason || "Alteração pendente.";
    state.rollbackExpiresAt = rb.expires_at;
    banner.classList.remove("hidden");

    const tick = () => {
      const left = Math.max(0, Math.ceil(state.rollbackExpiresAt - Date.now() / 1000));
      $("rollback-countdown").textContent = String(left);
      if (left <= 0) {
        clearInterval(state.rollbackInterval);
        state.rollbackInterval = null;
        setTimeout(() => {
          banner.classList.add("hidden");
          toast("Tempo esgotado — regras revertidas automaticamente.", "info");
          loadView(state.currentView);
        }, 1200);
      }
    };
    tick();
    state.rollbackInterval = setInterval(tick, 1000);
  }

  // --- Interface Dropdowns ---

  function populateInterfaceSelects(interfaces) {
    state.interfaces = interfaces || [];
    const names = state.interfaces.map((i) => i.name).filter(Boolean);
    document.querySelectorAll("select.iface-select").forEach((sel) => {
      const prev = sel.value;
      const includeAny = sel.dataset.includeAny === "true";
      sel.innerHTML = "";
      if (includeAny) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "Qualquer interface";
        sel.appendChild(opt);
      }
      names.forEach((name) => {
        const iface = state.interfaces.find((x) => x.name === name);
        const ips = iface?.ipv4?.length ? ` (${iface.ipv4.join(", ")})` : "";
        const opt = document.createElement("option");
        opt.value = name;
        opt.textContent = `${name}${ips}`;
        sel.appendChild(opt);
      });
      if (prev && [...sel.options].some((o) => o.value === prev)) {
        sel.value = prev;
      }
    });
  }

  // --- Navigation ---

  function switchView(viewName) {
    const resolved = viewName === "access" ? "proxy" : viewName;
    state.currentView = resolved;
    $("page-title").textContent = VIEW_TITLES[resolved] || "Firewall";
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === resolved);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("hidden", sec.id !== `view-${resolved}`);
    });
    $("sidebar").classList.remove("open");
    window.scrollTo({ top: 0, behavior: "instant" });
    document.querySelector(".content")?.scrollTo({ top: 0, behavior: "instant" });
    loadView(resolved);
    syncHostsPolling();
  }

  async function loadView(viewName) {
    try {
      if (viewName === "overview") await renderOverview();
      else if (viewName === "traffic") await renderTrafficView();
      else if (viewName === "zones") await renderZonesView();
      else if (viewName === "vlans") await renderVlansView();
      else if (viewName === "dhcp") await renderDhcpView();
      else if (viewName === "hosts") await renderHostsView();
      else if (viewName === "capture") await renderCaptureView();
      else if (viewName === "qos") await renderQosView();
      else if (viewName === "ips") await renderIpsView();
      else if (viewName === "ids") await renderIdsView();
      else if (viewName === "ngfw") await renderNgfwView();
      else if (viewName === "access" || viewName === "proxy") await renderProxyView();
      else if (viewName === "vpn") await renderVpnView();
      else if (viewName === "objects") await renderObjectsView();
      else if (viewName === "rules") await renderRulesTable(state.currentTable);
      else if (viewName === "nat") await renderNatView();
      else if (viewName === "presets") await renderPresetsView();
      else if (viewName === "system") await renderSystemView();
      else if (viewName === "packages") await renderPackagesView();
      else if (viewName === "network") await renderNetworkView();
      else if (viewName === "backup") await renderBackupView();
      else if (viewName === "audit") await renderAuditView();
    } catch (err) {
      toast(err.message || "Falha ao carregar dados.", "error");
    }
  }

  // --- View: Control Center (Overview) ---

  async function renderOverview() {
    const data = await api("/api/control-center");
    const fw = data.firewall;
    const sys = data.system;

    $("sidebar-host").textContent = sys.hostname;
    $("sidebar-os").textContent = sys.os;
    $("sidebar-ipt-ver").textContent = fw.iptables_version;

    const ipFwdBadge = $("ip-forward-badge");
    ipFwdBadge.textContent = `IP Forward: ${sys.ip_forward ? "ATIVO" : "DESATIVADO"}`;
    ipFwdBadge.classList.toggle("on", Boolean(sys.ip_forward));

    const saveBtn = $("btn-save-persistent");
    saveBtn.classList.toggle("dirty", Boolean(fw.dirty));
    saveBtn.textContent = fw.dirty ? "Salvar Alterações *" : "Salvar Regras";

    updateRollbackUI(fw.rollback);
    populateInterfaceSelects(data.interfaces);

    $("metric-total-rules").textContent = String(fw.total_rules);
    $("metric-dirty-label").textContent = fw.dirty ? "Alterações não salvas" : "Regras sincronizadas";
    $("metric-kernel").textContent = `kernel ${sys.kernel}`;
    const upCount = data.interfaces.filter((i) => i.state === "UP" || i.name === "lo").length;
    $("metric-interfaces").textContent = `${upCount}/${data.interfaces.length}`;

    renderControlCenterDashboard(data);

    const filterChains = fw.tables.filter?.chains || [];
    const inputChain = filterChains.find((c) => c.name === "INPUT");
    const fwdChain = filterChains.find((c) => c.name === "FORWARD");
    $("metric-policy-input").textContent = inputChain?.policy || "—";
    $("metric-policy-forward").textContent = fwdChain?.policy || "—";

    // Policies box
    const policiesEl = $("overview-policies");
    policiesEl.innerHTML = filterChains
      .filter((c) => c.builtin)
      .map(
        (c) => `
      <div class="policy-row">
        <div class="list-row-meta">
          <strong class="mono">${escapeHtml(c.name)}</strong>
          <span class="list-row-sub">${c.rule_count} regras · ${c.packets} pkts (${formatBytes(c.bytes)})</span>
        </div>
        <div class="action-row">
          <span class="badge ${targetBadgeClass(c.policy)}">${escapeHtml(c.policy)}</span>
          <button class="btn btn-ghost btn-xs" data-toggle-policy="filter:${escapeHtml(c.name)}:${c.policy === "ACCEPT" ? "DROP" : "ACCEPT"}">
            Mudar para ${c.policy === "ACCEPT" ? "DROP" : "ACCEPT"}
          </button>
        </div>
      </div>`
      )
      .join("");

    // 4-Port Zones box on Overview
    const ifaceEl = $("overview-interfaces");
    const zonePorts = data.zones?.ports || [];
    if (zonePorts.length) {
      ifaceEl.innerHTML = zonePorts
        .map((p) => {
          const roleClass = p.role.startsWith("WAN") ? "badge-nat" : "badge-accept";
          const ipText = p.live_ipv4?.length
            ? p.live_ipv4.join(", ")
            : p.address || (p.mode === "dhcp" ? "DHCP" : "Não configurada");
          const stateClass =
            p.live_state === "UP"
              ? "badge-accept"
              : p.live_state === "UNASSIGNED"
              ? "badge-neutral"
              : "badge-reject";
          return `
        <div class="list-row">
          <div class="list-row-meta">
            <div>
              <span class="badge ${roleClass}">${escapeHtml(p.role)}</span>
              <strong class="mono">${escapeHtml(p.interface || "Sem placa")}</strong>
            </div>
            <span class="list-row-sub mono">${escapeHtml(ipText)}</span>
          </div>
          <span class="badge ${stateClass}">${escapeHtml(p.live_state)}</span>
        </div>`;
        })
        .join("");
    } else {
      ifaceEl.innerHTML = data.interfaces
        .map(
          (i) => `
        <div class="list-row">
          <div class="list-row-meta">
            <strong class="mono">${escapeHtml(i.name)}</strong>
            <span class="list-row-sub mono">${escapeHtml(i.ipv4.join(", ") || "Sem IPv4")}</span>
          </div>
          <span class="badge ${i.state === "UP" ? "badge-accept" : "badge-neutral"}">${escapeHtml(i.state)}</span>
        </div>`
        )
        .join("");
    }

    // Audit preview
    const auditBody = $("overview-audit-body");
    if (!data.recent_audit.length) {
      auditBody.innerHTML = `<tr><td colspan="4" class="empty-state">Nenhuma atividade registrada ainda.</td></tr>`;
    } else {
      auditBody.innerHTML = data.recent_audit
        .map(
          (e) => `
        <tr>
          <td class="mono">${escapeHtml(e.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td>${escapeHtml(e.actor)}</td>
          <td><span class="badge badge-neutral">${escapeHtml(e.action)}</span></td>
          <td class="mono rule-extra">${escapeHtml(e.details)}</td>
        </tr>`
        )
        .join("");
    }

    // Populate live WAN mini-sensors on Overview
    renderOverviewWanWidget().catch(() => {});
  }

  // --- View: PRTG-Style WAN & Network Interface Telemetry Dashboard ---

  function niceBitrateCeiling(maxBps) {
    const steps = [
      10_000,
      50_000,
      100_000,
      250_000,
      500_000,
      1_000_000,
      2_000_000,
      5_000_000,
      10_000_000,
      25_000_000,
      50_000_000,
      100_000_000,
      250_000_000,
      500_000_000,
      1_000_000_000,
      2_500_000_000,
      10_000_000_000,
    ];
    const target = Math.max(Number(maxBps || 0) * 1.18, 10_000);
    for (const s of steps) {
      if (s >= target) return s;
    }
    return Math.ceil(target / 1_000_000_000) * 1_000_000_000;
  }

  function getSelectedTrafficSensor() {
    if (!state.trafficData) return null;
    if (state.trafficSelected === "__wan_total__") {
      return state.trafficData.wan_aggregate;
    }
    const found = (state.trafficData.interfaces || []).find((i) => i.name === state.trafficSelected);
    return found || state.trafficData.wan_aggregate || (state.trafficData.interfaces || [])[0] || null;
  }

  function drawPrtgSparkline(canvas, points) {
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(120, Math.floor(rect.width || canvas.clientWidth || 260));
    const h = Math.max(54, Math.floor(rect.height || canvas.clientHeight || 76));
    const dpr = window.devicePixelRatio || 1;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle background grid
    ctx.strokeStyle = "rgba(50, 66, 86, 0.35)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 2; i += 1) {
      const y = Math.round((h / 3) * i) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const pts = Array.isArray(points) ? points : [];
    if (!pts.length) return;

    const maxVal = niceBitrateCeiling(
      pts.reduce((m, p) => Math.max(m, Number(p.rx_bps || 0), Number(p.tx_bps || 0)), 0)
    );
    const padY = 6;
    const plotH = h - padY * 2;
    const xOf = (idx) => (pts.length === 1 ? w : (idx / (pts.length - 1)) * w);
    const yOf = (val) => h - padY - (Math.min(val, maxVal) / maxVal) * plotH;

    // RX (Download) filled area
    ctx.beginPath();
    ctx.moveTo(xOf(0), h - padY);
    pts.forEach((p, idx) => ctx.lineTo(xOf(idx), yOf(p.rx_bps || 0)));
    ctx.lineTo(xOf(pts.length - 1), h - padY);
    ctx.closePath();
    const gradRx = ctx.createLinearGradient(0, padY, 0, h);
    gradRx.addColorStop(0, "rgba(57, 197, 207, 0.35)");
    gradRx.addColorStop(1, "rgba(57, 197, 207, 0.02)");
    ctx.fillStyle = gradRx;
    ctx.fill();

    // RX line
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = xOf(idx);
      const y = yOf(p.rx_bps || 0);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#39c5cf";
    ctx.lineWidth = 1.75;
    ctx.stroke();

    // TX (Upload) line
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = xOf(idx);
      const y = yOf(p.tx_bps || 0);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#4791ff";
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }

  function drawPrtgMainChart(sensor) {
    const canvas = $("traffic-main-canvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width || canvas.clientWidth || 720));
    const h = Math.max(220, Math.floor(rect.height || canvas.clientHeight || 290));
    const dpr = window.devicePixelRatio || 1;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const pad = { left: 74, right: 18, top: 18, bottom: 30 };
    const plotW = Math.max(60, w - pad.left - pad.right);
    const plotH = Math.max(60, h - pad.top - pad.bottom);

    const pts = sensor?.points || [];
    const maxRaw = pts.reduce((m, p) => Math.max(m, Number(p.rx_bps || 0), Number(p.tx_bps || 0)), 0);
    const yMax = niceBitrateCeiling(maxRaw);

    // Horizontal gridlines & Y-axis labels
    const yTicks = 4;
    ctx.font = '11px "JetBrains Mono", ui-monospace, monospace';
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= yTicks; i += 1) {
      const ratio = i / yTicks;
      const y = Math.round(pad.top + plotH * (1 - ratio)) + 0.5;
      ctx.strokeStyle = i === 0 ? "rgba(92, 114, 140, 0.5)" : "rgba(50, 66, 86, 0.45)";
      ctx.lineWidth = 1;
      ctx.setLineDash(i === 0 ? [] : [4, 4]);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      ctx.fillStyle = "#8b98a9";
      ctx.fillText(formatBitsPerSec(yMax * ratio), pad.left - 10, y);
    }
    ctx.setLineDash([]);

    if (!pts.length) {
      ctx.fillStyle = "#6c7a8c";
      ctx.textAlign = "center";
      ctx.font = '13px "Inter", sans-serif';
      ctx.fillText("Coletando amostras de tráfego (/proc/net/dev)...", pad.left + plotW / 2, pad.top + plotH / 2);
      return;
    }

    const xOf = (idx) =>
      pts.length === 1 ? pad.left + plotW : pad.left + (idx / (pts.length - 1)) * plotW;
    const yOf = (val) => pad.top + plotH - (Math.min(Number(val || 0), yMax) / yMax) * plotH;

    // X-axis time labels
    const xTickCount = Math.min(6, Math.max(2, pts.length));
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    ctx.fillStyle = "#8b98a9";
    for (let t = 0; t < xTickCount; t += 1) {
      const idx = Math.round((t / Math.max(1, xTickCount - 1)) * (pts.length - 1));
      const x = xOf(idx);
      ctx.fillText(formatShortTime(pts[idx].ts), x, pad.top + plotH + 9);
    }

    // RX (Download) gradient area
    ctx.beginPath();
    ctx.moveTo(xOf(0), pad.top + plotH);
    pts.forEach((p, idx) => ctx.lineTo(xOf(idx), yOf(p.rx_bps)));
    ctx.lineTo(xOf(pts.length - 1), pad.top + plotH);
    ctx.closePath();
    const gradRx = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
    gradRx.addColorStop(0, "rgba(57, 197, 207, 0.34)");
    gradRx.addColorStop(1, "rgba(57, 197, 207, 0.02)");
    ctx.fillStyle = gradRx;
    ctx.fill();

    // TX (Upload) gradient area
    ctx.beginPath();
    ctx.moveTo(xOf(0), pad.top + plotH);
    pts.forEach((p, idx) => ctx.lineTo(xOf(idx), yOf(p.tx_bps)));
    ctx.lineTo(xOf(pts.length - 1), pad.top + plotH);
    ctx.closePath();
    const gradTx = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
    gradTx.addColorStop(0, "rgba(47, 129, 247, 0.24)");
    gradTx.addColorStop(1, "rgba(47, 129, 247, 0.01)");
    ctx.fillStyle = gradTx;
    ctx.fill();

    // RX stroke
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = xOf(idx);
      const y = yOf(p.rx_bps);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#39c5cf";
    ctx.lineWidth = 2.2;
    ctx.stroke();

    // TX stroke
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = xOf(idx);
      const y = yOf(p.tx_bps);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#4791ff";
    ctx.lineWidth = 2;
    ctx.stroke();

    // Hover crosshair & point markers
    const hIdx = state.trafficHoverIdx;
    if (hIdx != null && hIdx >= 0 && hIdx < pts.length) {
      const hp = pts[hIdx];
      const hx = xOf(hIdx);
      const hyRx = yOf(hp.rx_bps);
      const hyTx = yOf(hp.tx_bps);

      ctx.strokeStyle = "rgba(230, 237, 243, 0.35)";
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(hx, pad.top);
      ctx.lineTo(hx, pad.top + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      [
        { y: hyRx, color: "#39c5cf" },
        { y: hyTx, color: "#4791ff" },
      ].forEach((dot) => {
        ctx.beginPath();
        ctx.arc(hx, dot.y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = dot.color;
        ctx.fill();
        ctx.lineWidth = 1.5;
        ctx.strokeStyle = "#0c1015";
        ctx.stroke();
      });
    }
  }

  function buildPrtgSensorCardHtml(nic, { selected = false, overviewMode = false } = {}) {
    const rxLabel = nic.is_wan ? "Download (RX)" : "Entrada (RX)";
    const txLabel = nic.is_wan ? "Upload (TX)" : "Saída (TX)";
    const roleBadge = nic.is_wan ? "badge-nat" : nic.role.startsWith("VLAN") ? "badge-reject" : "badge-accept";
    const statusText = nic.status === "up" ? "UP" : nic.status === "warning" ? "ALERTA" : "QUEDA";
    const statusPillClass = nic.status;
    const speedText = nic.speed_mbps
      ? nic.speed_mbps >= 1000
        ? `${(nic.speed_mbps / 1000).toFixed(nic.speed_mbps % 1000 === 0 ? 0 : 1)} Gbps`
        : `${nic.speed_mbps} Mbps`
      : "Virtual/Auto";
    const ipStr = (nic.ipv4 || []).join(", ") || "Sem IPv4";
    const errs = Number(nic.stats?.rx_errors || 0) + Number(nic.stats?.tx_errors || 0);
    const drops = Number(nic.stats?.rx_drops || 0) + Number(nic.stats?.tx_drops || 0);
    const dataAttr = overviewMode
      ? `data-open-traffic-nic="${escapeHtml(nic.name)}"`
      : `data-select-traffic-nic="${escapeHtml(nic.name)}"`;

    return `
      <article class="prtg-sensor-card status-${escapeHtml(nic.status)} ${selected ? "selected" : ""}" ${dataAttr}>
        <div class="prtg-sensor-head">
          <div>
            <div class="prtg-sensor-title">
              <span class="prtg-dot ${escapeHtml(nic.status)}"></span>
              <span class="badge ${roleBadge}">${escapeHtml(nic.role)}</span>
              <strong class="mono">${escapeHtml(nic.name === "__wan_total__" ? "WAN1 + WAN2" : nic.name)}</strong>
            </div>
            <div class="list-row-sub mono" style="margin-top:3px;">${escapeHtml(ipStr)} · ${escapeHtml(speedText)}</div>
          </div>
          <span class="prtg-status-pill ${escapeHtml(statusPillClass)}">${escapeHtml(statusText)}${
            nic.current?.utilization_pct != null ? ` · ${nic.current.utilization_pct}%` : ""
          }</span>
        </div>

        <div class="prtg-sensor-rates">
          <div class="prtg-rate-box">
            <span class="prtg-channel-label">${escapeHtml(rxLabel)}</span>
            <strong class="mono traffic-rx">↓ ${escapeHtml(formatBitsPerSec(nic.current?.rx_bps))}</strong>
            <span class="prtg-channel-meta mono">Pico ${escapeHtml(formatBitsPerSec(nic.stats?.peak_rx_bps))} · Méd ${escapeHtml(formatBitsPerSec(nic.stats?.avg_rx_bps))}</span>
          </div>
          <div class="prtg-rate-box">
            <span class="prtg-channel-label">${escapeHtml(txLabel)}</span>
            <strong class="mono traffic-tx">↑ ${escapeHtml(formatBitsPerSec(nic.current?.tx_bps))}</strong>
            <span class="prtg-channel-meta mono">Pico ${escapeHtml(formatBitsPerSec(nic.stats?.peak_tx_bps))} · Méd ${escapeHtml(formatBitsPerSec(nic.stats?.avg_tx_bps))}</span>
          </div>
        </div>

        <div class="prtg-sparkline-wrap">
          <canvas class="prtg-sparkline" data-spark-nic="${escapeHtml(nic.name)}"></canvas>
        </div>

        <div class="prtg-sensor-foot mono">
          <span>Sessão: ↓ ${escapeHtml(formatBytes(nic.stats?.rx_bytes_session))} · ↑ ${escapeHtml(formatBytes(nic.stats?.tx_bytes_session))}</span>
          <span>${escapeHtml(Number((nic.current?.rx_pps || 0) + (nic.current?.tx_pps || 0)).toFixed(0))} pkt/s · ${errs} err · ${drops} drop</span>
        </div>
      </article>`;
  }

  async function renderOverviewWanWidget() {
    const grid = $("overview-wan-grid");
    if (!grid) return;
    const data = await api("/api/traffic/interfaces?window=120");
    const wanNics = (data.interfaces || []).filter((i) => i.is_wan);
    const list = wanNics.length ? wanNics : (data.interfaces || []).slice(0, 2);
    if (!list.length) {
      grid.innerHTML = `<div class="empty-state">Nenhuma placa de rede detectada para monitoramento.</div>`;
      return;
    }
    grid.innerHTML = list.map((nic) => buildPrtgSensorCardHtml(nic, { overviewMode: true })).join("");
    list.forEach((nic) => {
      const cv = grid.querySelector(`canvas[data-spark-nic="${CSS.escape(nic.name)}"]`);
      drawPrtgSparkline(cv, nic.points || []);
    });
  }

  function renderSelectedTrafficDetails() {
    const sensor = getSelectedTrafficSensor();
    if (!sensor) return;

    const dot = $("traffic-main-dot");
    dot.className = `prtg-dot ${sensor.status || "up"}`;
    $("traffic-main-title").textContent =
      sensor.name === "__wan_total__"
        ? sensor.label
        : `${sensor.role} · ${sensor.name}`;

    const speedTxt = sensor.speed_mbps ? `${sensor.speed_mbps} Mbps` : "Link virtual/auto";
    const ipTxt = (sensor.ipv4 || []).join(", ") || "Sem IPv4";
    const metaParts = [ipTxt, speedTxt];
    if (sensor.mac) metaParts.push(`MAC ${sensor.mac}`);
    if (sensor.mtu) metaParts.push(`MTU ${sensor.mtu}`);
    $("traffic-main-sub").textContent = metaParts.join(" · ");

    drawPrtgMainChart(sensor);

    const rxTitle = sensor.is_wan ? "Download (RX)" : "Entrada (RX)";
    const txTitle = sensor.is_wan ? "Upload (TX)" : "Saída (TX)";
    const errs = Number(sensor.stats?.rx_errors || 0) + Number(sensor.stats?.tx_errors || 0);
    const drops = Number(sensor.stats?.rx_drops || 0) + Number(sensor.stats?.tx_drops || 0);
    const totalPps = Number(sensor.current?.rx_pps || 0) + Number(sensor.current?.tx_pps || 0);

    $("traffic-main-channels").innerHTML = `
      <div class="prtg-channel-card">
        <span class="prtg-channel-label">${escapeHtml(rxTitle)}</span>
        <strong class="prtg-channel-val mono traffic-rx">↓ ${escapeHtml(formatBitsPerSec(sensor.current?.rx_bps))}</strong>
        <span class="prtg-channel-meta mono">Média ${escapeHtml(formatBitsPerSec(sensor.stats?.avg_rx_bps))} · Pico ${escapeHtml(formatBitsPerSec(sensor.stats?.peak_rx_bps))}</span>
        <span class="prtg-channel-meta mono">Sessão ${escapeHtml(formatBytes(sensor.stats?.rx_bytes_session))} · Total ${escapeHtml(formatBytes(sensor.stats?.rx_bytes_total))}</span>
      </div>
      <div class="prtg-channel-card">
        <span class="prtg-channel-label">${escapeHtml(txTitle)}</span>
        <strong class="prtg-channel-val mono traffic-tx">↑ ${escapeHtml(formatBitsPerSec(sensor.current?.tx_bps))}</strong>
        <span class="prtg-channel-meta mono">Média ${escapeHtml(formatBitsPerSec(sensor.stats?.avg_tx_bps))} · Pico ${escapeHtml(formatBitsPerSec(sensor.stats?.peak_tx_bps))}</span>
        <span class="prtg-channel-meta mono">Sessão ${escapeHtml(formatBytes(sensor.stats?.tx_bytes_session))} · Total ${escapeHtml(formatBytes(sensor.stats?.tx_bytes_total))}</span>
      </div>
      <div class="prtg-channel-card">
        <span class="prtg-channel-label">Taxa de Pacotes</span>
        <strong class="prtg-channel-val mono">${escapeHtml(totalPps.toFixed(1))} pkt/s</strong>
        <span class="prtg-channel-meta mono">RX ${escapeHtml(Number(sensor.current?.rx_pps || 0).toFixed(1))} pkt/s · TX ${escapeHtml(Number(sensor.current?.tx_pps || 0).toFixed(1))} pkt/s</span>
        <span class="prtg-channel-meta mono">Janela: ${Math.round((state.trafficData?.window_seconds || 300) / 60)} min (${(sensor.points || []).length} pts)</span>
      </div>
      <div class="prtg-channel-card">
        <span class="prtg-channel-label">Saúde do Sensor</span>
        <strong class="prtg-channel-val mono">${escapeHtml(sensor.status === "up" ? "OK (UP)" : sensor.status === "warning" ? "ALERTA" : "QUEDA")}</strong>
        <span class="prtg-channel-meta mono">Uso link: ${sensor.current?.utilization_pct != null ? `${sensor.current.utilization_pct}%` : "N/A"} · ${escapeHtml(speedTxt)}</span>
        <span class="prtg-channel-meta mono">Erros: ${errs} · Drops: ${drops}</span>
      </div>`;
  }

  async function renderTrafficView() {
    const data = await api(`/api/traffic/interfaces?window=${state.trafficWindow}`);
    state.trafficData = data;
    const s = data.summary || {};

    $("traffic-kpi-wan-rx").textContent = formatBitsPerSec(s.wan_rx_bps || 0);
    $("traffic-kpi-wan-rx-sub").textContent = `Pico ${formatBitsPerSec(s.wan_peak_rx_bps || 0)} · Sessão ${formatBytes(s.wan_rx_bytes_session || 0)}`;
    $("traffic-kpi-wan-tx").textContent = formatBitsPerSec(s.wan_tx_bps || 0);
    $("traffic-kpi-wan-tx-sub").textContent = `Pico ${formatBitsPerSec(s.wan_peak_tx_bps || 0)} · Sessão ${formatBytes(s.wan_tx_bytes_session || 0)}`;

    $("traffic-kpi-sensors").textContent = `${s.sensors_up || 0} / ${s.sensors_total || 0} UP`;
    $("traffic-kpi-status-pills").innerHTML = `
      <span class="prtg-status-pill up">● ${s.sensors_up || 0} OK</span>
      ${s.sensors_warning ? `<span class="prtg-status-pill warning">● ${s.sensors_warning} Alerta</span>` : ""}
      ${s.sensors_down ? `<span class="prtg-status-pill down">● ${s.sensors_down} Queda</span>` : ""}`;

    $("traffic-kpi-pps").textContent = `${Number(s.total_pps || 0).toFixed(0)} pkt/s`;
    $("traffic-kpi-health").textContent = `${s.total_errors || 0} erros · ${s.total_drops || 0} drops`;
    const xdpPpsEl = $("traffic-kpi-xdp-drops");
    const xdpSubEl = $("traffic-kpi-xdp-sub");
    if (xdpPpsEl && xdpSubEl) {
      xdpPpsEl.textContent = `${Number(s.xdp_drop_pps || 0).toFixed(0)} pkt/s`;
      xdpSubEl.textContent = `${s.xdp_active ? "XDP ativo" : "XDP inativo"} · ${Number(s.xdp_total_drops || 0).toLocaleString("pt-BR")} total`;
    }

    // Build quick sensor selector tabs
    const allTabs = [data.wan_aggregate, ...(data.interfaces || [])].filter(Boolean);
    if (!allTabs.some((t) => t.name === state.trafficSelected)) {
      state.trafficSelected = "__wan_total__";
    }
    $("traffic-sensor-tabs").innerHTML = allTabs
      .map(
        (t) => `
      <button type="button" class="prtg-sensor-tab ${t.name === state.trafficSelected ? "active" : ""}" data-select-traffic-nic="${escapeHtml(t.name)}">
        <span class="prtg-dot ${escapeHtml(t.status || "up")}"></span>
        <span>${escapeHtml(t.name === "__wan_total__" ? "WAN Total" : `${t.role} (${t.name})`)}</span>
        <span class="mono traffic-rx">↓${escapeHtml(formatBitsPerSec(t.current?.rx_bps))}</span>
      </button>`
      )
      .join("");

    renderSelectedTrafficDetails();

    // Render PRTG Sensor Cards Grid (all physical + VLAN interfaces)
    const grid = $("traffic-sensors-grid");
    const nics = data.interfaces || [];
    if (!nics.length) {
      grid.innerHTML = `<div class="empty-state">Nenhuma placa de rede detectada em /proc/net/dev.</div>`;
    } else {
      grid.innerHTML = nics
        .map((nic) => buildPrtgSensorCardHtml(nic, { selected: nic.name === state.trafficSelected }))
        .join("");
      nics.forEach((nic) => {
        const cv = grid.querySelector(`canvas[data-spark-nic="${CSS.escape(nic.name)}"]`);
        drawPrtgSparkline(cv, nic.points || []);
      });
    }
  }

  // --- View: 4-Port Zones (WAN1, WAN2, LAN, LAN_BACKUP) ---

  function drawZonesCards(ports, availableIfaces) {
    const grid = $("zones-cards-grid");
    const ifaceOptions = (selected) => {
      const opts = [`<option value="">Não atribuída</option>`];
      (availableIfaces || []).forEach((iface) => {
        const ips = iface.ipv4?.length ? ` · ${iface.ipv4[0]}` : "";
        const sel = iface.name === selected ? "selected" : "";
        opts.push(
          `<option value="${escapeHtml(iface.name)}" ${sel}>${escapeHtml(iface.name)} (${escapeHtml(iface.state)}${escapeHtml(ips)})</option>`
        );
      });
      if (selected && !(availableIfaces || []).some((i) => i.name === selected)) {
        opts.push(`<option value="${escapeHtml(selected)}" selected>${escapeHtml(selected)} (offline)</option>`);
      }
      return opts.join("");
    };

    grid.innerHTML = ports
      .map((p) => {
        const isWan = p.role === "WAN1" || p.role === "WAN2";
        const roleBadge = isWan ? "badge-nat" : "badge-accept";
        const stateBadge =
          p.live_state === "UP"
            ? "badge-accept"
            : p.live_state === "UNASSIGNED"
            ? "badge-neutral"
            : "badge-reject";
        const isStatic = p.mode === "static";
        return `
        <article class="zone-card" data-zone-role="${escapeHtml(p.role)}">
          <div class="zone-card-head">
            <div>
              <h3 class="zone-card-title"><span class="badge ${roleBadge}">${escapeHtml(p.role)}</span> ${escapeHtml(p.label || p.role)}</h3>
              <p class="zone-card-desc">${escapeHtml(p.description || "")}</p>
            </div>
            <span class="badge ${stateBadge}">${escapeHtml(p.live_state || "—")}</span>
          </div>

          <div class="form-row-2">
            <div class="field">
              <label>Placa de Rede</label>
              <select class="zone-iface">${ifaceOptions(p.interface)}</select>
            </div>
            <div class="field">
              <label>Modo de Endereçamento</label>
              <select class="zone-mode">
                <option value="dhcp" ${p.mode === "dhcp" ? "selected" : ""}>DHCP (Automático)</option>
                <option value="static" ${p.mode === "static" ? "selected" : ""}>Estático (IP/CIDR)</option>
                <option value="manual" ${p.mode === "manual" ? "selected" : ""}>Manual (gerenciar pelo SO)</option>
              </select>
            </div>
          </div>

          <div class="form-row-2">
            <div class="field">
              <label>IP / Máscara (CIDR)</label>
              <input class="zone-address mono" type="text" value="${escapeHtml(p.address || "")}" placeholder="${isWan ? "Ex: 200.10.10.2/30" : p.role === "LAN" ? "10.10.20.1/24" : "10.10.30.1/24"}" ${isStatic ? "" : "disabled"} />
            </div>
            <div class="field">
              <label>${isWan ? "Gateway (opcional no DHCP)" : "Gateway (opcional)"}</label>
              <input class="zone-gateway mono" type="text" value="${escapeHtml(p.gateway || "")}" placeholder="${isWan ? "Ex: 200.10.10.1" : "Deixe vazio na LAN"}" />
            </div>
          </div>

          ${
            isWan
              ? `<div class="field">
                  <label>Métrica da Rota Padrão (menor = maior prioridade)</label>
                  <input class="zone-metric mono" type="number" min="1" max="9999" value="${escapeHtml(p.metric ?? (p.role === "WAN1" ? 100 : 200))}" />
                </div>`
              : `<input class="zone-metric" type="hidden" value="" />`
          }

          <div class="zone-live-meta mono">
            <span>IP atual: ${escapeHtml(p.live_ipv4?.join(", ") || "—")}</span>
            ${p.live_gateway ? `<span>GW: ${escapeHtml(p.live_gateway)}</span>` : ""}
            ${p.live_mac ? `<span>MAC: ${escapeHtml(p.live_mac)}</span>` : ""}
          </div>
        </article>`;
      })
      .join("");
  }

  function drawFailoverLive(foState) {
    const container = $("failover-live-grid");
    const wans = foState?.wans || {};
    const active = foState?.active_wan;
    container.innerHTML = ["WAN1", "WAN2"]
      .map((role) => {
        const w = wans[role] || { status: "unknown", interface: null, gateway: null, latency_ms: null };
        const stClass =
          w.status === "online"
            ? "badge-accept"
            : w.status === "offline"
            ? "badge-drop"
            : "badge-neutral";
        const isActive = active === role;
        return `
        <div class="wan-health-card">
          <div class="list-row-meta">
            <div>
              <strong class="mono">${role}</strong>
              <span class="mono list-row-sub">${escapeHtml(w.interface || "não atribuída")}</span>
              ${isActive ? `<span class="badge badge-nat">LINK ATIVO</span>` : ""}
            </div>
            <span class="list-row-sub mono">
              ${w.gateway ? `GW ${escapeHtml(w.gateway)}` : "Sem gateway"}
              ${w.latency_ms != null ? ` · ${w.latency_ms} ms` : ""}
            </span>
          </div>
          <span class="badge ${stClass}">${escapeHtml(String(w.status || "unknown").toUpperCase())}</span>
        </div>`;
      })
      .join("");
  }

  function drawPbrRules() {
    const container = $("pbr-rules-list");
    if (!container) return;
    if (!state.pbrRules.length) {
      container.innerHTML = `<p class="panel-subtitle">Nenhuma regra PBR cadastrada. Todo tráfego segue a rota padrão Dual-WAN.</p>`;
      return;
    }
    container.innerHTML = state.pbrRules
      .map(
        (r, idx) => `
      <div class="pbr-row" data-pbr-idx="${idx}">
        <input type="text" class="pbr-name" value="${escapeHtml(r.name || "")}" placeholder="Nome (ex: Servidores)" />
        <input type="text" class="pbr-source mono" value="${escapeHtml(r.source || "")}" placeholder="10.10.30.0/24" />
        <select class="pbr-wan">
          <option value="WAN1" ${r.target_wan === "WAN1" ? "selected" : ""}>Sair por WAN1</option>
          <option value="WAN2" ${r.target_wan === "WAN2" ? "selected" : ""}>Sair por WAN2</option>
        </select>
        <button type="button" class="btn btn-danger btn-xs" data-pbr-del="${idx}">Remover</button>
      </div>`
      )
      .join("");
  }

  function syncPbrFromDom() {
    const rows = [...document.querySelectorAll(".pbr-row")];
    state.pbrRules = rows
      .map((row, idx) => ({
        id: state.pbrRules[idx]?.id || `pbr_${idx + 1}`,
        name: row.querySelector(".pbr-name")?.value.trim() || `Regra ${idx + 1}`,
        source: row.querySelector(".pbr-source")?.value.trim() || "",
        target_wan: row.querySelector(".pbr-wan")?.value || "WAN2",
        enabled: true,
      }))
      .filter((r) => Boolean(r.source));
  }

  async function renderZonesView() {
    const data = await api("/api/zones");
    drawZonesCards(data.ports, data.available_interfaces);
    $("zones-allow-lan-backup").checked = Boolean(data.allow_lan_to_backup);
    const fo = data.failover || {};
    $("failover-enabled").checked = Boolean(fo.enabled);
    if ($("failover-mode")) $("failover-mode").value = fo.mode || "failover";
    $("failover-check-host").value = fo.check_host || "1.1.1.1";
    $("failover-interval").value = fo.interval_seconds || 15;
    if ($("failover-w1-weight")) $("failover-w1-weight").value = fo.wan1_weight || 1;
    if ($("failover-w2-weight")) $("failover-w2-weight").value = fo.wan2_weight || 1;
    $("failover-failback").checked = fo.failback !== false;
    state.pbrRules = Array.isArray(data.pbr_rules) ? data.pbr_rules.map((r) => ({ ...r })) : [];
    drawPbrRules();
    drawFailoverLive(data.failover_state);
  }

  function collectZonesPayload() {
    const cards = [...document.querySelectorAll(".zone-card")];
    const ports = cards.map((card) => {
      const role = card.dataset.zoneRole;
      const mode = card.querySelector(".zone-mode").value;
      const metricRaw = card.querySelector(".zone-metric").value.trim();
      return {
        role,
        interface: card.querySelector(".zone-iface").value || null,
        mode,
        address: mode === "static" ? card.querySelector(".zone-address").value.trim() || null : null,
        gateway: card.querySelector(".zone-gateway").value.trim() || null,
        metric: metricRaw ? Number(metricRaw) : null,
      };
    });
    syncPbrFromDom();
    return {
      ports,
      allow_lan_to_backup: $("zones-allow-lan-backup").checked,
      apply_network: $("zones-apply-network").checked,
      apply_firewall_rules: $("zones-apply-firewall").checked,
      failover: {
        enabled: $("failover-enabled").checked,
        mode: $("failover-mode")?.value || "failover",
        check_host: $("failover-check-host").value.trim() || "1.1.1.1",
        interval_seconds: Number($("failover-interval").value || 15),
        failback: $("failover-failback").checked,
        wan1_weight: Number($("failover-w1-weight")?.value || 1),
        wan2_weight: Number($("failover-w2-weight")?.value || 1),
      },
      pbr_rules: state.pbrRules,
    };
  }

  // --- View: VLANs (802.1Q) ---

  function updateVlanPreview() {
    const parent = $("vlan-parent")?.value || "ens5";
    const vid = $("vlan-id")?.value.trim() || "10";
    const addr = $("vlan-address")?.value.trim();
    const rawName = `${parent}.${vid}`;
    const ifname = rawName.length <= 15 ? rawName : `vlan${vid}`;
    const ipPart = addr ? ` · IP: ${addr}` : " · Modo L2 (sem IP)";
    $("vlan-preview").textContent = `Interface: ${ifname} (802.1Q ID ${vid} em ${parent})${ipPart} · Persistência: /etc/network/interfaces.d/99-fw-vlans`;
  }

  async function renderVlansView() {
    const data = await api("/api/vlans");
    const parentSel = $("vlan-parent");
    const prev = parentSel.value;
    parentSel.innerHTML = (data.parent_interfaces || [])
      .map((p) => {
        const roleTag = p.role ? ` [${p.role}]` : "";
        const ipTag = p.ipv4?.length ? ` · ${p.ipv4[0]}` : "";
        return `<option value="${escapeHtml(p.name)}">${escapeHtml(p.name)}${escapeHtml(roleTag)} (${escapeHtml(p.state)}${escapeHtml(ipTag)})</option>`;
      })
      .join("");
    if (prev && [...parentSel.options].some((o) => o.value === prev)) {
      parentSel.value = prev;
    } else if (data.default_parent) {
      parentSel.value = data.default_parent;
    }
    updateVlanPreview();

    const tbody = $("vlans-tbody");
    const list = data.vlans || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">Nenhuma VLAN 802.1Q configurada ainda. Use o formulário acima para criar.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((v) => {
        const ipDisplay = v.live_ipv4?.length ? v.live_ipv4.join(", ") : v.address || "L2 (sem IP)";
        const policies = [];
        if (v.allow_internet) policies.push(`<span class="badge badge-accept">Internet</span>`);
        if (v.isolate_internal) policies.push(`<span class="badge badge-reject">Isolada</span>`);
        if (!policies.length) policies.push(`<span class="badge badge-neutral">Manual</span>`);
        const stClass = v.live_state === "UP" ? "badge-accept" : "badge-reject";
        return `
        <tr>
          <td class="mono"><strong>${escapeHtml(v.ifname)}</strong></td>
          <td class="mono"><span class="badge badge-nat">${escapeHtml(v.vlan_id)}</span></td>
          <td class="mono">${escapeHtml(v.parent_interface)}</td>
          <td>${escapeHtml(v.name || "—")}</td>
          <td class="mono">${escapeHtml(ipDisplay)}</td>
          <td><div class="action-row">${policies.join("")}</div></td>
          <td><span class="badge ${stClass}">${escapeHtml(v.live_state || "—")}</span></td>
          <td>
            <div class="row-actions">
              <button class="btn btn-danger-outline btn-xs" data-delete-vlan="${escapeHtml(v.ifname)}">Excluir</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  // --- View: DHCP Server (dnsmasq) ---

  async function renderDhcpView() {
    const data = await api("/api/dhcp");
    const svc = data.service || {};
    $("dhcp-metric-service").textContent = !svc.installed
      ? "AUSENTE"
      : svc.active
      ? "ATIVO"
      : "PARADO";
    $("dhcp-metric-version").textContent = svc.version || "dnsmasq";
    const enabledPools = (data.pools || []).filter((p) => p.enabled).length;
    $("dhcp-metric-pools").textContent = String(enabledPools);
    $("dhcp-metric-leases").textContent = String(data.active_leases_count || 0);
    $("dhcp-metric-reservations").textContent = String((data.reservations || []).length);
    $("dhcp-dns-enabled").checked = Boolean(data.dns_enabled);

    const existingByIface = {};
    (data.pools || []).forEach((p) => {
      existingByIface[p.interface] = p;
    });

    const localNets = data.local_networks || [];
    const grid = $("dhcp-pools-grid");
    if (!localNets.length) {
      grid.innerHTML = `<div class="empty-state">Nenhuma rede local (LAN, LAN Backup ou VLAN) configurada ainda. Configure primeiro em <strong>Portas &amp; Zonas</strong> ou <strong>VLANs</strong>.</div>`;
    } else {
      grid.innerHTML = localNets
        .map((net) => {
          const saved = existingByIface[net.interface];
          const sug = net.suggestion || {};
          const enabled = saved ? Boolean(saved.enabled) : false;
          const start = saved?.range_start || sug.range_start || "";
          const end = saved?.range_end || sug.range_end || "";
          const mask = saved?.netmask || sug.netmask || "255.255.255.0";
          const gw = saved?.gateway || sug.gateway || "";
          const dns = (saved?.dns_servers || ["1.1.1.1", "8.8.8.8"]).join(", ");
          const lease = saved?.lease_time || "12h";
          const domain = saved?.domain || "";
          return `
          <article class="zone-card dhcp-pool-card" data-dhcp-iface="${escapeHtml(net.interface)}">
            <div class="zone-card-head">
              <div>
                <h3 class="zone-card-title"><span class="badge badge-accept">${escapeHtml(net.role)}</span> <span class="mono">${escapeHtml(net.interface)}</span></h3>
                <p class="zone-card-desc mono">${escapeHtml(net.cidr || "Sem IP configurado na interface")}</p>
              </div>
              <label class="switch-control">
                <input type="checkbox" class="dhcp-enabled" ${enabled ? "checked" : ""} />
                <span>Ativo</span>
              </label>
            </div>

            <div class="form-row-2">
              <div class="field">
                <label>IP Inicial *</label>
                <input class="dhcp-start mono" type="text" value="${escapeHtml(start)}" placeholder="Ex: 10.10.20.100" />
              </div>
              <div class="field">
                <label>IP Final *</label>
                <input class="dhcp-end mono" type="text" value="${escapeHtml(end)}" placeholder="Ex: 10.10.20.200" />
              </div>
            </div>

            <div class="form-row-2">
              <div class="field">
                <label>Máscara</label>
                <input class="dhcp-mask mono" type="text" value="${escapeHtml(mask)}" placeholder="255.255.255.0" />
              </div>
              <div class="field">
                <label>Gateway (Router)</label>
                <input class="dhcp-gw mono" type="text" value="${escapeHtml(gw)}" placeholder="Ex: 10.10.20.1" />
              </div>
            </div>

            <div class="form-row-3">
              <div class="field">
                <label>Servidores DNS</label>
                <input class="dhcp-dns mono" type="text" value="${escapeHtml(dns)}" placeholder="1.1.1.1, 8.8.8.8" />
              </div>
              <div class="field">
                <label>Tempo de Lease</label>
                <input class="dhcp-lease mono" type="text" value="${escapeHtml(lease)}" placeholder="12h" />
              </div>
              <div class="field">
                <label>Domínio (opcional)</label>
                <input class="dhcp-domain mono" type="text" value="${escapeHtml(domain)}" placeholder="lan.local" />
              </div>
            </div>
          </article>`;
        })
        .join("");
    }

    const resvTbody = $("dhcp-reservations-tbody");
    const resvs = data.reservations || [];
    if (!resvs.length) {
      resvTbody.innerHTML = `<tr><td colspan="5" class="empty-state">Nenhuma reserva estática cadastrada.</td></tr>`;
    } else {
      resvTbody.innerHTML = resvs
        .map(
          (r) => `
        <tr>
          <td class="mono">${escapeHtml(r.mac)}</td>
          <td class="mono"><strong>${escapeHtml(r.ip)}</strong></td>
          <td class="mono">${escapeHtml(r.hostname || "—")}</td>
          <td>${escapeHtml(r.comment || "—")}</td>
          <td>
            <div class="row-actions">
              <button class="btn btn-danger-outline btn-xs" data-delete-resv="${escapeHtml(r.mac)}">Excluir</button>
            </div>
          </td>
        </tr>`
        )
        .join("");
    }
  }

  function collectDhcpPoolsPayload() {
    const cards = [...document.querySelectorAll(".dhcp-pool-card")];
    const pools = [];
    for (const card of cards) {
      const enabled = card.querySelector(".dhcp-enabled").checked;
      const range_start = card.querySelector(".dhcp-start").value.trim();
      const range_end = card.querySelector(".dhcp-end").value.trim();
      // Only include pools that are enabled or have a range filled in
      if (!enabled && (!range_start || !range_end)) continue;
      const dnsRaw = card.querySelector(".dhcp-dns").value.trim();
      const dns_servers = dnsRaw
        ? dnsRaw
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : [];
      pools.push({
        interface: card.dataset.dhcpIface,
        enabled,
        range_start,
        range_end,
        netmask: card.querySelector(".dhcp-mask").value.trim() || "255.255.255.0",
        gateway: card.querySelector(".dhcp-gw").value.trim() || null,
        dns_servers,
        lease_time: card.querySelector(".dhcp-lease").value.trim() || "12h",
        domain: card.querySelector(".dhcp-domain").value.trim() || null,
      });
    }
    return {
      dns_enabled: $("dhcp-dns-enabled").checked,
      ensure_firewall_rules: $("dhcp-ensure-fw").checked,
      pools,
    };
  }

  // --- View: Host Monitor & Consumption Ranking ---

  async function renderHostsView() {
    const data = await api("/api/hosts");
    state.hosts = data.hosts || [];
    state.hostsTraffic = data.traffic || {};
    const s = data.summary || {};
    const tr = data.traffic || {};

    $("hosts-metric-online").textContent = `${s.online || 0} / ${s.total || 0}`;
    const scanPart = s.last_scan_at
      ? `Ping ${s.last_scan_at.replace("T", " ").slice(11, 19)}`
      : `${s.dhcp_leases || 0} DHCP`;
    $("hosts-metric-scan").textContent = `${scanPart} · ${s.blocked || 0} bloqueado(s)`;

    $("hosts-metric-rx").textContent = formatBytes(s.total_rx_bytes || 0);
    $("hosts-metric-rx-rate").textContent = `↓ ${formatSpeed(s.total_rx_bps || 0)} agora`;
    $("hosts-metric-tx").textContent = formatBytes(s.total_tx_bytes || 0);
    $("hosts-metric-tx-rate").textContent = `↑ ${formatSpeed(s.total_tx_bps || 0)} agora`;
    $("hosts-metric-total-bytes").textContent = formatBytes(s.total_bytes || 0);

    const topHost = (tr.ranking || [])[0];
    $("hosts-metric-top").textContent =
      topHost && topHost.total_bytes > 0
        ? `Top #1: ${topHost.hostname || topHost.ip} (${topHost.share_pct}%)`
        : "Top consumidor: aguardando tráfego";

    const sinceStr = tr.since ? tr.since.replace("T", " ").slice(0, 19) + " UTC" : "início";
    $("hosts-ranking-subtitle").innerHTML = tr.available
      ? `Contabilizado via <code>iptables/mangle</code> (NAT + Proxy) desde <span class="mono">${escapeHtml(sinceStr)}</span>.`
      : `Contadores <code>iptables/mangle</code> indisponíveis neste ambiente.`;

    drawHostsRanking();
    drawHostsTable();
  }

  function ipToSortTuple(ip) {
    return String(ip || "")
      .split(".")
      .map((n) => String(Number(n) || 0).padStart(3, "0"))
      .join(".");
  }

  function drawHostsRanking() {
    const container = $("hosts-ranking-list");
    if (!container) return;
    const mode = $("hosts-ranking-mode")?.value || "total";

    const metricOf = (h) => {
      if (mode === "rx") return Number(h.rx_bytes || 0);
      if (mode === "tx") return Number(h.tx_bytes || 0);
      if (mode === "speed") return Number(h.total_bps || 0);
      return Number(h.total_bytes || 0);
    };

    const sorted = [...state.hosts].sort((a, b) => {
      const diff = metricOf(b) - metricOf(a);
      if (diff !== 0) return diff;
      return Number(b.total_bytes || 0) - Number(a.total_bytes || 0);
    });

    const top = sorted.slice(0, 10);
    if (!top.length) {
      container.innerHTML = `<div class="empty-state">Nenhum host descoberto ainda. Conecte dispositivos na LAN/VLAN ou clique em "Verificar Hosts (Ping)".</div>`;
      return;
    }

    const maxVal = Math.max(...top.map(metricOf), 1);
    const totalSum = top.reduce((acc, h) => acc + metricOf(h), 0);

    container.innerHTML = top
      .map((h, idx) => {
        const rank = idx + 1;
        const val = metricOf(h);
        const rxVal = mode === "speed" ? Number(h.rx_bps || 0) : Number(h.rx_bytes || 0);
        const txVal = mode === "speed" ? Number(h.tx_bps || 0) : Number(h.tx_bytes || 0);

        let rxPct = 0;
        let txPct = 0;
        if (val > 0) {
          if (mode === "rx") {
            rxPct = Math.max(2, (rxVal / maxVal) * 100);
          } else if (mode === "tx") {
            txPct = Math.max(2, (txVal / maxVal) * 100);
          } else {
            const totalBarPct = Math.max(2, (val / maxVal) * 100);
            const sumDir = rxVal + txVal || 1;
            rxPct = (rxVal / sumDir) * totalBarPct;
            txPct = (txVal / sumDir) * totalBarPct;
          }
        }

        const pctShare = totalSum > 0 ? ((val / totalSum) * 100).toFixed(1) : "0.0";
        const rankClass = rank <= 3 ? `rank-${rank}` : "";
        const stBadge =
          h.status === "online"
            ? `<span class="badge badge-accept">ON</span>`
            : `<span class="badge badge-neutral">${escapeHtml((h.status || "OFF").toUpperCase())}</span>`;
        const blkBadge = h.blocked ? `<span class="badge badge-drop">BLOQUEADO</span>` : "";

        const primaryDisplay = mode === "speed" ? formatSpeed(val) : formatBytes(val);
        const liveSpeedHint =
          mode === "speed"
            ? `Acumulado: ${formatBytes(h.total_bytes)}`
            : h.total_bps > 0
            ? `↓ ${formatSpeed(h.rx_bps)} · ↑ ${formatSpeed(h.tx_bps)}`
            : `${pctShare}% do Top`;

        return `
        <div class="ranking-row">
          <span class="rank-pos mono ${rankClass}">#${rank}</span>
          <div class="rank-host">
            <div class="rank-host-name">${escapeHtml(h.hostname || h.ip)} ${blkBadge}</div>
            <div class="rank-host-sub mono">
              ${stBadge}
              <span>${escapeHtml(h.ip)}</span>
              <span>· ${escapeHtml(h.zone_role || "LAN")}</span>
            </div>
          </div>
          <div class="rank-bar-wrap">
            <div class="rank-bar-track" title="Download: ${escapeHtml(formatBytes(h.rx_bytes))} | Upload: ${escapeHtml(formatBytes(h.tx_bytes))}">
              <div class="rank-bar-rx" style="width:${rxPct.toFixed(2)}%"></div>
              <div class="rank-bar-tx" style="width:${txPct.toFixed(2)}%"></div>
            </div>
            <div class="rank-bar-meta mono">
              <span class="traffic-rx">↓ ${escapeHtml(mode === "speed" ? formatSpeed(h.rx_bps) : formatBytes(h.rx_bytes))}</span>
              <span class="traffic-tx">↑ ${escapeHtml(mode === "speed" ? formatSpeed(h.tx_bps) : formatBytes(h.tx_bytes))}</span>
            </div>
          </div>
          <div class="rank-totals">
            <div class="rank-total-main">
              <strong class="mono">${escapeHtml(primaryDisplay)}</strong>
              <span class="rank-share mono">${escapeHtml(liveSpeedHint)}</span>
            </div>
            ${
              h.blocked
                ? `<button class="btn btn-success btn-xs" data-unblock-host="${escapeHtml(h.ip)}">Desbloquear</button>`
                : `<button class="btn btn-danger-outline btn-xs" data-block-host="${escapeHtml(h.ip)}">Bloquear</button>`
            }
          </div>
        </div>`;
      })
      .join("");
  }

  function drawHostsTable() {
    const q = ($("hosts-search")?.value || "").trim().toLowerCase();
    const filter = $("hosts-filter")?.value || "all";
    const sortBy = $("hosts-sort")?.value || "total";
    const tbody = $("hosts-tbody");

    const filtered = state.hosts.filter((h) => {
      if (filter === "online" && h.status !== "online") return false;
      if (filter === "traffic" && Number(h.total_bytes || 0) <= 0) return false;
      if (filter === "dhcp" && h.origin !== "dhcp") return false;
      if (filter === "reserved" && !h.reserved) return false;
      if (filter === "blocked" && !h.blocked) return false;
      if (!q) return true;
      const hay = `${h.ip} ${h.mac} ${h.hostname} ${h.interface} ${h.zone_role} ${h.comment}`.toLowerCase();
      return hay.includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === "speed") return (b.total_bps || 0) - (a.total_bps || 0) || (b.total_bytes || 0) - (a.total_bytes || 0);
      if (sortBy === "rx") return (b.rx_bytes || 0) - (a.rx_bytes || 0);
      if (sortBy === "tx") return (b.tx_bytes || 0) - (a.tx_bytes || 0);
      if (sortBy === "ip") return ipToSortTuple(a.ip).localeCompare(ipToSortTuple(b.ip));
      if (sortBy === "status") {
        const rank = (s) => (s === "online" ? 0 : s === "stale" ? 1 : 2);
        return rank(a.status) - rank(b.status) || (b.total_bytes || 0) - (a.total_bytes || 0);
      }
      // Default: total consumption desc, then IP asc
      return (b.total_bytes || 0) - (a.total_bytes || 0) || ipToSortTuple(a.ip).localeCompare(ipToSortTuple(b.ip));
    });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">Nenhum host encontrado para os filtros selecionados.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((h) => {
        const stClass =
          h.status === "online"
            ? "badge-accept"
            : h.status === "stale"
            ? "badge-reject"
            : "badge-neutral";
        const lat = h.latency_ms != null ? ` · ${h.latency_ms} ms` : "";
        const originLabel =
          h.origin === "dhcp"
            ? `DHCP${h.lease_expires ? ` (${h.lease_expires === "Permanente" ? "Perm." : h.lease_expires.slice(11, 19)})` : ""}`
            : h.origin === "reservation"
            ? "Reserva"
            : h.origin === "traffic"
            ? "Histórico"
            : `ARP ${h.arp_state}`;
        const hostBadges = [
          h.reserved ? `<span class="badge badge-nat">FIXO</span>` : "",
          h.blocked ? `<span class="badge badge-drop">BLOQUEADO (${h.blocked_packets} pkts)</span>` : "",
        ]
          .filter(Boolean)
          .join(" ");

        return `
        <tr>
          <td><span class="badge ${stClass}">${escapeHtml(h.status.toUpperCase())}${escapeHtml(lat)}</span></td>
          <td>
            <div><strong>${escapeHtml(h.hostname || "—")}</strong> ${hostBadges}</div>
            ${h.comment ? `<span class="rule-comment">${escapeHtml(h.comment)}</span>` : ""}
          </td>
          <td class="mono">
            <div><strong>${escapeHtml(h.ip)}</strong></div>
            <div class="list-row-sub">${escapeHtml(h.mac || "sem MAC")}</div>
          </td>
          <td class="mono">
            <div><span class="badge badge-neutral">${escapeHtml(h.zone_role)}</span> ${escapeHtml(h.interface || "")}</div>
            <div class="list-row-sub">${escapeHtml(originLabel)}</div>
          </td>
          <td class="mono">
            <div class="traffic-cell">
              <strong class="traffic-rx">↓ ${escapeHtml(formatBytes(h.rx_bytes))}</strong>
              <span class="traffic-rate ${h.rx_bps > 0 ? "active" : ""}">${escapeHtml(formatSpeed(h.rx_bps))}</span>
            </div>
          </td>
          <td class="mono">
            <div class="traffic-cell">
              <strong class="traffic-tx">↑ ${escapeHtml(formatBytes(h.tx_bytes))}</strong>
              <span class="traffic-rate ${h.tx_bps > 0 ? "active" : ""}">${escapeHtml(formatSpeed(h.tx_bps))}</span>
            </div>
          </td>
          <td class="mono">
            <div class="traffic-cell">
              <strong>${escapeHtml(formatBytes(h.total_bytes))}</strong>
              <span class="traffic-rate">${escapeHtml(Number(h.share_pct || 0).toFixed(1))}%</span>
            </div>
          </td>
          <td>
            <div class="row-actions">
              ${
                h.mac
                  ? `<button class="btn btn-secondary btn-xs" data-allow-host-mac="${escapeHtml(h.mac)}|${escapeHtml(h.hostname || "")}|${escapeHtml(h.ip)}">Liberar MAC</button>`
                  : ""
              }
              ${
                h.mac && !h.reserved
                  ? `<button class="btn btn-secondary btn-xs" data-pin-host="${escapeHtml(h.mac)}|${escapeHtml(h.ip)}|${escapeHtml(h.hostname || "")}">Fixar IP</button>`
                  : ""
              }
              ${
                h.blocked
                  ? `<button class="btn btn-success btn-xs" data-unblock-host="${escapeHtml(h.ip)}">Desbloquear</button>`
                  : `<button class="btn btn-danger-outline btn-xs" data-block-host="${escapeHtml(h.ip)}">Bloquear</button>`
              }
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  // --- Unified View: Proxy, Captive Portal, MACs, Groups, Filters & Live SNI Logs ---

  function splitLines(text) {
    return String(text || "")
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function switchWebTab(tabName) {
    state.webTab = tabName || "mode";
    document.querySelectorAll(".web-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.webTab === state.webTab);
    });
    document.querySelectorAll(".web-pane").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `web-pane-${state.webTab}`);
    });
    if (state.webTab === "logs") {
      loadProxyLogs();
    }
    syncHostsPolling();
  }

  function renderCategoryCheckboxes(containerId, categories, checkedIds, inputName) {
    const el = $(containerId);
    if (!el) return;
    const set = new Set(checkedIds || []);
    el.innerHTML = Object.entries(categories || {})
      .map(
        ([id, cat]) => `
        <label>
          <input type="checkbox" name="${inputName}" value="${escapeHtml(id)}" ${set.has(id) ? "checked" : ""} />
          <span>${escapeHtml(cat.label)} (${(cat.domains || []).length})</span>
        </label>`
      )
      .join("");
  }

  function updateActiveModeCards(proxyData, acData) {
    const cards = {
      transparent: $("mode-card-transparent"),
      mac_dns: $("mode-card-mac-dns"),
      explicit: $("mode-card-explicit"),
    };
    Object.values(cards).forEach((c) => c && c.classList.remove("active"));
    if (proxyData?.enabled && proxyData?.transparent_mode) {
      cards.transparent?.classList.add("active");
    } else if (!proxyData?.enabled && (acData?.enabled || acData?.dns_filter_enabled)) {
      cards.mac_dns?.classList.add("active");
    } else if (proxyData?.enabled && !proxyData?.transparent_mode) {
      cards.explicit?.classList.add("active");
    }
  }

  function applyWebModePreset(modeKey) {
    if (modeKey === "transparent") {
      $("ac-enabled").checked = true;
      $("ac-mode").value = "mac_and_portal";
      $("proxy-enabled").checked = true;
      $("proxy-transparent-mode").checked = true;
      $("proxy-force-block").checked = false;
      $("proxy-transparent-ports-row")?.classList.remove("hidden");
      toast("Perfil 'Transparente SNI + Portal / MAC' pré-configurado. Clique em 'Salvar Acesso' e 'Salvar Proxy' para aplicar.", "info");
    } else if (modeKey === "mac_dns") {
      $("ac-enabled").checked = true;
      $("ac-mode").value = "mac_only";
      $("ac-dns-enabled").checked = true;
      $("ac-dns-force").checked = true;
      $("proxy-enabled").checked = false;
      $("proxy-transparent-mode").checked = false;
      $("proxy-transparent-ports-row")?.classList.add("hidden");
      toast("Perfil 'Somente MAC + Filtro DNS' pré-configurado. Clique em 'Salvar Acesso' e 'Salvar Proxy' para aplicar.", "info");
    } else if (modeKey === "explicit") {
      $("ac-enabled").checked = false;
      $("proxy-enabled").checked = true;
      $("proxy-transparent-mode").checked = false;
      $("proxy-require-auth").checked = true;
      $("proxy-wpad-dhcp").checked = true;
      $("proxy-force-block").checked = true;
      $("proxy-transparent-ports-row")?.classList.add("hidden");
      toast("Perfil 'Proxy Explícito Autenticado (3128 + WPAD)' pré-configurado. Clique em 'Salvar Proxy' para aplicar.", "info");
    }

    document.querySelectorAll(".mode-card").forEach((c) => {
      c.classList.toggle("active", c.dataset.selectWebMode === modeKey);
    });
    $("btn-web-apply-all")?.classList.add("dirty");
    $("ac-settings-form")?.querySelector('button[type="submit"]')?.classList.add("dirty");
    $("proxy-settings-form")?.querySelector('button[type="submit"]')?.classList.add("dirty");
  }

  function drawAuthorizedMacs() {
    const macTbody = $("ac-macs-tbody");
    if (!macTbody) return;
    const macs = state.accessData?.allowed_macs || [];
    const q = ($("ac-mac-search")?.value || "").trim().toLowerCase();
    const filtered = macs.filter((m) => {
      if (!q) return true;
      return `${m.mac} ${m.label || ""} ${m.group || ""} ${m.ip_hint || ""}`.toLowerCase().includes(q);
    });
    if (!filtered.length) {
      macTbody.innerHTML = `<tr><td colspan="5" class="empty-state">${
        q ? "Nenhum MAC corresponde à busca." : 'Nenhum MAC liberado ainda. Adicione ao lado ou clique em "Liberar" nos hosts detectados.'
      }</td></tr>`;
      return;
    }
    macTbody.innerHTML = filtered
      .map(
        (m) => `
      <tr>
        <td class="mono">
          <div><strong>${escapeHtml(m.mac)}</strong></div>
          ${m.ip_hint ? `<div class="list-row-sub">${escapeHtml(m.ip_hint)}</div>` : ""}
        </td>
        <td>${escapeHtml(m.label || "—")}</td>
        <td><span class="badge badge-nat">${escapeHtml(m.group || "padrao")}</span></td>
        <td><span class="badge ${m.enabled !== false ? "badge-accept" : "badge-neutral"}">${m.enabled !== false ? "LIBERADO" : "INATIVO"}</span></td>
        <td>
          <div class="row-actions">
            <button class="btn btn-secondary btn-xs" data-edit-ac-mac="${escapeHtml(m.mac)}">Editar</button>
            <button class="btn btn-danger-outline btn-xs" data-del-ac-mac="${escapeHtml(m.mac)}">Remover</button>
          </div>
        </td>
      </tr>`
      )
      .join("");
  }

  async function renderProxyView() {
    const [data, acData, hostsRes] = await Promise.all([
      api("/api/proxy"),
      api("/api/access-control"),
      api("/api/hosts").catch(() => ({ hosts: [] })),
    ]);
    state.proxyData = data;
    state.accessData = acData;

    const svc = data.service || {};
    const users = data.users || [];
    const activeUsers = users.filter((u) => u.enabled).length;
    const groups = data.groups || [];
    const macs = acData.allowed_macs || [];
    const activeMacs = macs.filter((m) => m.enabled !== false).length;
    const sessions = acData.sessions || [];
    const catCount = Object.keys(data.categories || {}).length;

    // 1. Unified KPI Strip
    $("proxy-metric-service").textContent = !svc.installed
      ? "AUSENTE"
      : svc.active
      ? "ATIVO"
      : "PARADO";
    $("proxy-metric-port").textContent = data.transparent_mode
      ? `SNI HTTP ${data.transparent_http_port || 3129} · HTTPS ${data.transparent_https_port || 3130}`
      : `Porta ${data.port} · ${data.require_auth ? "Auth 407" : "Aberto"}`;

    $("ac-metric-status").textContent = !acData.enabled
      ? "LIVRE"
      : acData.mode === "mac_only"
      ? "SOMENTE MAC"
      : "PORTAL + MAC";
    $("ac-metric-mode").textContent = `${activeMacs} MAC(s) · ${sessions.length} sessão(ões) ativa(s)`;

    $("proxy-metric-users").textContent = `${activeUsers}/${users.length}`;
    $("proxy-metric-groups").textContent = `${groups.length} grupos · ${catCount} categorias`;

    $("ac-metric-dns").textContent = acData.dns_filter_enabled ? "ATIVO" : "DESATIVADO";
    $("ac-metric-dns-count").textContent = `${acData.dns_blocked_count || 0} domínios bloqueados`;

    // 2. Live Pipeline Strip
    const pipePortal = $("pipe-portal");
    if (pipePortal) {
      pipePortal.classList.toggle("on", Boolean(acData.enabled));
      $("pipe-portal-text").textContent = !acData.enabled
        ? "OFF"
        : acData.mode === "mac_only"
        ? `MAC (${activeMacs})`
        : `PORTAL+MAC (${sessions.length + activeMacs})`;
    }
    const pipeSquid = $("pipe-squid");
    if (pipeSquid) {
      pipeSquid.classList.toggle("on", Boolean(data.enabled && svc.active));
      $("pipe-squid-text").textContent = !data.enabled
        ? "OFF"
        : data.transparent_mode
        ? `SNI ${data.transparent_http_port}/${data.transparent_https_port}`
        : `EXPLÍCITO ${data.port}`;
    }
    const pipeDns = $("pipe-dns");
    if (pipeDns) {
      pipeDns.classList.toggle("on", Boolean(acData.dns_filter_enabled));
      $("pipe-dns-text").textContent = acData.dns_filter_enabled
        ? `ON (${acData.dns_blocked_count || 0})`
        : "OFF";
    }

    // 3. Tab Count Badges & Hints
    if ($("wtab-count-sessions")) $("wtab-count-sessions").textContent = String(sessions.length);
    if ($("wtab-count-macs")) $("wtab-count-macs").textContent = String(activeMacs);
    if ($("wtab-count-groups")) $("wtab-count-groups").textContent = String(groups.length);
    if ($("proxy-pac-hint")) {
      $("proxy-pac-hint").textContent = data.transparent_mode
        ? `Transparente SNI · ${data.active_identities_count || 0} identidade(s) ativa(s)`
        : `WPAD/PAC: ${window.location.origin}/wpad.dat`;
    }

    const warnBanner = $("proxy-no-users-warn");
    if (warnBanner) {
      const needsUsers =
        (data.enabled && data.require_auth && !data.transparent_mode) ||
        (acData.enabled && acData.mode === "mac_and_portal");
      warnBanner.classList.toggle("hidden", !(needsUsers && activeUsers === 0));
    }

    const sniBadge = $("proxy-sni-badge");
    if (sniBadge) {
      if (svc.openssl_sni_supported) {
        sniBadge.textContent = "squid-openssl SNI OK";
        sniBadge.className = "badge badge-accept";
      } else if (svc.installed) {
        sniBadge.textContent = "Requer squid-openssl (rode install.sh)";
        sniBadge.className = "badge badge-drop";
      } else {
        sniBadge.textContent = "Squid não instalado";
        sniBadge.className = "badge badge-neutral";
      }
    }

    // 4. Mode Cards & Clear Dirty State
    updateActiveModeCards(data, acData);
    $("btn-web-apply-all")?.classList.remove("dirty");
    $("ac-settings-form")?.querySelector('button[type="submit"]')?.classList.remove("dirty");
    $("proxy-settings-form")?.querySelector('button[type="submit"]')?.classList.remove("dirty");

    // 5. Populate Access Control & DNS Form Fields
    $("ac-enabled").checked = Boolean(acData.enabled);
    $("ac-mode").value = acData.mode || "mac_and_portal";
    $("ac-timeout").value = acData.session_timeout_minutes ?? 480;
    $("ac-portal-title").value = acData.portal_title || "FW — Acesso à Internet";
    $("ac-portal-msg").value =
      acData.portal_message || "Informe seu usuário e senha para liberar o acesso à rede.";

    $("ac-dns-enabled").checked = Boolean(acData.dns_filter_enabled);
    $("ac-dns-force").checked = acData.force_dns_redirect !== false;
    $("ac-dns-upstreams").value = (acData.dns_upstream_servers || ["1.1.1.1", "8.8.8.8"]).join(", ");
    $("ac-dns-blocked").value = (acData.dns_blocked_domains || []).join("\n");
    $("ac-dns-allowed").value = (acData.dns_allowed_domains || []).join("\n");
    renderCategoryCheckboxes("ac-dns-cats", data.categories, acData.dns_blocked_categories, "ac-dns-cat");

    // 6. Populate Proxy & Global Filter Form Fields
    $("proxy-enabled").checked = Boolean(data.enabled);
    $("proxy-port").value = data.port || 3128;
    $("proxy-realm").value = data.auth_realm || "FW Proxy - Autenticacao Obrigatoria";
    $("proxy-transparent-mode").checked = Boolean(data.transparent_mode);
    $("proxy-t-http-port").value = data.transparent_http_port || 3129;
    $("proxy-t-https-port").value = data.transparent_https_port || 3130;
    $("proxy-transparent-ports-row")?.classList.toggle("hidden", !data.transparent_mode);
    $("proxy-require-auth").checked = Boolean(data.require_auth);
    $("proxy-wpad-dhcp").checked = data.wpad_dhcp_enabled !== false;
    $("proxy-ensure-input").checked = Boolean(data.ensure_firewall_input);
    $("proxy-force-block").checked = Boolean(data.force_proxy_block_direct);
    $("proxy-subnets").value = (data.allowed_subnets || []).join("\n");
    $("proxy-bypass").value = (data.bypass_ips || []).join("\n");
    $("proxy-global-blocked").value = (data.global_blocked_domains || []).join("\n");
    $("proxy-global-allowed").value = (data.global_allowed_domains || []).join("\n");

    renderCategoryCheckboxes("proxy-global-cats", data.categories, data.global_blocked_categories, "proxy-global-cat");
    renderCategoryCheckboxes("proxy-group-cats", data.categories, [], "proxy-group-cat");

    // 7. Populate Group Selectors (Users + MACs)
    const groupOptionsHtml = groups.length
      ? groups
          .map(
            (g) =>
              `<option value="${escapeHtml(g.name)}">${escapeHtml(g.name)} — ${escapeHtml(g.description || g.policy)}</option>`
          )
          .join("")
      : `<option value="padrao">padrao</option>`;

    for (const selId of ["pu-group", "ac-mac-group"]) {
      const sel = $(selId);
      if (!sel) continue;
      const prev = sel.value;
      sel.innerHTML = groupOptionsHtml;
      if (prev && [...sel.options].some((o) => o.value === prev)) {
        sel.value = prev;
      } else if ([...sel.options].some((o) => o.value === "padrao")) {
        sel.value = "padrao";
      }
    }

    // 8. Active Captive Portal Sessions Table
    const sessBody = $("ac-sessions-tbody");
    if (!sessions.length) {
      sessBody.innerHTML = `<tr><td colspan="7" class="empty-state">Nenhuma sessão ativa no Portal Cativo no momento.</td></tr>`;
    } else {
      sessBody.innerHTML = sessions
        .map(
          (s) => `
        <tr>
          <td class="mono"><strong>${escapeHtml(s.username)}</strong>${s.full_name ? `<div class="list-row-sub">${escapeHtml(s.full_name)}</div>` : ""}</td>
          <td><span class="badge badge-nat">${escapeHtml(s.group || "padrao")}</span></td>
          <td class="mono">${escapeHtml(s.ip)}</td>
          <td class="mono">${escapeHtml(s.mac || "—")}</td>
          <td class="mono">${escapeHtml((s.login_at || "").replace("T", " ").slice(0, 19))}</td>
          <td class="mono">${escapeHtml(s.expires_at ? s.expires_at.replace("T", " ").slice(0, 19) : "Sem limite")}</td>
          <td>
            <div class="row-actions">
              <button class="btn btn-danger-outline btn-xs" data-disconnect-portal="${escapeHtml(s.ip)}">Desconectar</button>
            </div>
          </td>
        </tr>`
        )
        .join("");
    }

    // 9. Users Table
    const usersBody = $("proxy-users-tbody");
    if (!users.length) {
      usersBody.innerHTML = `<tr><td colspan="6" class="empty-state">Nenhum usuário cadastrado. Crie usuários ao lado para o Portal Cativo e Proxy.</td></tr>`;
    } else {
      usersBody.innerHTML = users
        .map((u) => {
          const exc = [];
          if (u.allowed_domains?.length) exc.push(`+${u.allowed_domains.length} liber.`);
          if (u.blocked_domains?.length) exc.push(`-${u.blocked_domains.length} bloq.`);
          return `
          <tr>
            <td class="mono"><strong>${escapeHtml(u.username)}</strong></td>
            <td>${escapeHtml(u.full_name || "—")}</td>
            <td><span class="badge badge-nat">${escapeHtml(u.group)}</span></td>
            <td class="mono list-row-sub">${escapeHtml(exc.join(" · ") || "Herda do grupo")}</td>
            <td><span class="badge ${u.enabled ? "badge-accept" : "badge-drop"}">${u.enabled ? "ATIVO" : "SUSPENSO"}</span></td>
            <td>
              <div class="row-actions">
                <button class="btn btn-secondary btn-xs" data-edit-puser="${escapeHtml(u.username)}">Editar</button>
                <button class="btn btn-danger-outline btn-xs" data-del-puser="${escapeHtml(u.username)}">Excluir</button>
              </div>
            </td>
          </tr>`;
        })
        .join("");
    }

    // 10. Authorized MACs Table & Quick Discovered Hosts (with inline group selector!)
    drawAuthorizedMacs();
    const knownMacSet = new Set(macs.map((m) => m.mac.toLowerCase()));
    const quickHosts = (hostsRes.hosts || []).filter((h) => h.mac && !knownMacSet.has(h.mac.toLowerCase()));
    const quickEl = $("ac-quick-hosts");
    const shortGrpOpts = groups.length
      ? groups
          .map(
            (g) =>
              `<option value="${escapeHtml(g.name)}" ${g.name === "padrao" ? "selected" : ""}>${escapeHtml(g.name)}</option>`
          )
          .join("")
      : `<option value="padrao">padrao</option>`;

    if (!quickHosts.length) {
      quickEl.innerHTML = `<div class="empty-state">Todos os hosts com MAC detectados já estão liberados (ou nenhum host descoberto ainda).</div>`;
    } else {
      quickEl.innerHTML = quickHosts
        .slice(0, 12)
        .map(
          (h) => `
        <div class="host-quick-row">
          <div class="list-row-meta">
            <div><strong>${escapeHtml(h.hostname || h.ip)}</strong> <span class="badge badge-neutral">${escapeHtml(h.zone_role || "LAN")}</span></div>
            <span class="list-row-sub mono">${escapeHtml(h.mac)} · ${escapeHtml(h.ip)}</span>
          </div>
          <div class="host-quick-actions">
            <select class="quick-mac-group-sel" aria-label="Grupo">${shortGrpOpts}</select>
            <button type="button" class="btn btn-primary btn-xs" data-allow-host-mac="${escapeHtml(h.mac)}|${escapeHtml(h.hostname || "")}|${escapeHtml(h.ip)}">Liberar</button>
          </div>
        </div>`
        )
        .join("");
    }

    // 11. Groups List (showing both Users count and MACs count!)
    const groupsEl = $("proxy-groups-list");
    const userCount = {};
    const macCount = {};
    users.forEach((u) => {
      userCount[u.group] = (userCount[u.group] || 0) + 1;
    });
    macs.forEach((m) => {
      const g = m.group || "padrao";
      macCount[g] = (macCount[g] || 0) + 1;
    });
    groupsEl.innerHTML = groups
      .map((g) => {
        const policyBadge =
          g.policy === "deny_except_allowed"
            ? `<span class="badge badge-reject">WHITELIST ESTRITA</span>`
            : `<span class="badge badge-accept">BLACKLIST</span>`;
        const catsText = (g.blocked_categories || []).length
          ? `Bloqueia: ${(g.blocked_categories || []).join(", ")}`
          : "Sem categorias bloqueadas";
        const timeText = g.time_window ? ` · Horário: ${g.time_window}` : "";
        return `
        <div class="list-row">
          <div class="list-row-meta">
            <div>
              <strong class="mono">${escapeHtml(g.name)}</strong>
              ${policyBadge}
              <span class="badge badge-neutral">${userCount[g.name] || 0} usu. · ${macCount[g.name] || 0} MAC</span>
            </div>
            <span class="list-row-sub">${escapeHtml(g.description || "")}</span>
            <span class="list-row-sub mono">${escapeHtml(catsText)}${escapeHtml(timeText)}</span>
          </div>
          <div class="action-row">
            <button class="btn btn-secondary btn-xs" data-edit-pgroup="${escapeHtml(g.name)}">Editar</button>
            <button class="btn btn-danger-outline btn-xs" data-del-pgroup="${escapeHtml(g.name)}">Excluir</button>
          </div>
        </div>`;
      })
      .join("");

    // 12. Categories List
    const catsEl = $("proxy-categories-list");
    catsEl.innerHTML = Object.entries(data.categories || {})
      .map(
        ([id, cat]) => `
      <div class="list-row">
        <div class="list-row-meta">
          <div>
            <strong>${escapeHtml(cat.label)}</strong>
            <span class="badge badge-neutral mono">${escapeHtml(id)}</span>
            <span class="list-row-sub">${(cat.domains || []).length} domínios</span>
          </div>
          <span class="list-row-sub mono">${escapeHtml((cat.domains || []).slice(0, 6).join(", "))}${(cat.domains || []).length > 6 ? " ..." : ""}</span>
        </div>
        <div class="action-row">
          <button class="btn btn-secondary btn-xs" data-edit-pcat="${escapeHtml(id)}">Editar</button>
          <button class="btn btn-danger-outline btn-xs" data-del-pcat="${escapeHtml(id)}">Excluir</button>
        </div>
      </div>`
      )
      .join("");

    switchWebTab(state.webTab);
  }

  const renderAccessView = renderProxyView;

  function showWebFeedback(message, isError = false) {
    const box = $("proxy-test-result");
    const out = $("proxy-test-output");
    if (!box || !out) return;
    box.classList.remove("hidden");
    out.textContent = message;
    out.style.color = isError ? "var(--red)" : "#79c0ff";
  }

  async function saveAccessControlSettings(submitBtn = null) {
    const origText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Salvando...";
    }
    try {
      const dnsCats = [...document.querySelectorAll('input[name="ac-dns-cat"]:checked')].map((el) => el.value);
      const res = await api("/api/access-control/settings", {
        method: "PUT",
        body: JSON.stringify({
          enabled: $("ac-enabled").checked,
          mode: $("ac-mode").value,
          session_timeout_minutes: Number($("ac-timeout").value || 480),
          portal_title: $("ac-portal-title").value.trim() || "FW — Acesso à Internet",
          portal_message: $("ac-portal-msg").value.trim() || "Informe seu usuário e senha.",
          protected_interfaces: [],
          dns_filter_enabled: $("ac-dns-enabled").checked,
          force_dns_redirect: $("ac-dns-force").checked,
          dns_upstream_servers: splitLines($("ac-dns-upstreams").value),
          dns_blocked_categories: dnsCats,
          dns_blocked_domains: splitLines($("ac-dns-blocked").value),
          dns_allowed_domains: splitLines($("ac-dns-allowed").value),
        }),
      });
      const msg = (res.notes && res.notes.join(" ")) || "Controle de Acesso e DNS aplicados.";
      showWebFeedback(`Acesso OK: ${msg}`, false);
      toast(msg, "success");
      await renderProxyView();
      return res;
    } catch (err) {
      showWebFeedback(`Erro ao salvar Acesso: ${err.message}`, true);
      throw err;
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  }

  async function saveProxySettings(submitBtn = null) {
    const origText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Aplicando...";
    }
    try {
      const globalCats = [...document.querySelectorAll('input[name="proxy-global-cat"]:checked')].map((el) => el.value);
      const res = await api("/api/proxy/settings", {
        method: "PUT",
        body: JSON.stringify({
          enabled: $("proxy-enabled").checked,
          port: Number($("proxy-port").value || 3128),
          transparent_mode: Boolean($("proxy-transparent-mode")?.checked),
          transparent_http_port: Number($("proxy-t-http-port")?.value || 3129),
          transparent_https_port: Number($("proxy-t-https-port")?.value || 3130),
          require_auth: $("proxy-require-auth").checked,
          auth_realm: $("proxy-realm").value.trim() || "FW Proxy",
          allowed_subnets: splitLines($("proxy-subnets").value),
          bypass_ips: splitLines($("proxy-bypass").value),
          force_proxy_block_direct: $("proxy-force-block").checked,
          wpad_dhcp_enabled: $("proxy-wpad-dhcp").checked,
          ensure_firewall_input: $("proxy-ensure-input").checked,
          global_blocked_categories: globalCats,
          global_blocked_domains: splitLines($("proxy-global-blocked").value),
          global_allowed_domains: splitLines($("proxy-global-allowed").value),
        }),
      });
      const msg = (res.notes && res.notes.join(" ")) || "Configurações do Proxy aplicadas.";
      showWebFeedback(`Proxy OK: ${msg}`, false);
      toast(msg, "success");
      await renderProxyView();
      return res;
    } catch (err) {
      showWebFeedback(`Erro ao salvar Proxy: ${err.message}`, true);
      throw err;
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  }

  async function saveAllWebSettings() {
    const btn = $("btn-web-apply-all");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "1/2 Aplicando Acesso...";
    }
    try {
      const dnsCats = [...document.querySelectorAll('input[name="ac-dns-cat"]:checked')].map((el) => el.value);
      const acRes = await api("/api/access-control/settings", {
        method: "PUT",
        body: JSON.stringify({
          enabled: $("ac-enabled").checked,
          mode: $("ac-mode").value,
          session_timeout_minutes: Number($("ac-timeout").value || 480),
          portal_title: $("ac-portal-title").value.trim() || "FW — Acesso à Internet",
          portal_message: $("ac-portal-msg").value.trim() || "Informe seu usuário e senha.",
          protected_interfaces: [],
          dns_filter_enabled: $("ac-dns-enabled").checked,
          force_dns_redirect: $("ac-dns-force").checked,
          dns_upstream_servers: splitLines($("ac-dns-upstreams").value),
          dns_blocked_categories: dnsCats,
          dns_blocked_domains: splitLines($("ac-dns-blocked").value),
          dns_allowed_domains: splitLines($("ac-dns-allowed").value),
        }),
      });
      if (btn) btn.textContent = "2/2 Aplicando Proxy SNI...";
      const globalCats = [...document.querySelectorAll('input[name="proxy-global-cat"]:checked')].map((el) => el.value);
      const pRes = await api("/api/proxy/settings", {
        method: "PUT",
        body: JSON.stringify({
          enabled: $("proxy-enabled").checked,
          port: Number($("proxy-port").value || 3128),
          transparent_mode: Boolean($("proxy-transparent-mode")?.checked),
          transparent_http_port: Number($("proxy-t-http-port")?.value || 3129),
          transparent_https_port: Number($("proxy-t-https-port")?.value || 3130),
          require_auth: $("proxy-require-auth").checked,
          auth_realm: $("proxy-realm").value.trim() || "FW Proxy",
          allowed_subnets: splitLines($("proxy-subnets").value),
          bypass_ips: splitLines($("proxy-bypass").value),
          force_proxy_block_direct: $("proxy-force-block").checked,
          wpad_dhcp_enabled: $("proxy-wpad-dhcp").checked,
          ensure_firewall_input: $("proxy-ensure-input").checked,
          global_blocked_categories: globalCats,
          global_blocked_domains: splitLines($("proxy-global-blocked").value),
          global_allowed_domains: splitLines($("proxy-global-allowed").value),
        }),
      });
      const summary = [...(acRes.notes || []), ...(pRes.notes || [])].join(" · ");
      showWebFeedback(`Tudo aplicado! ${summary}`, false);
      toast("Perfil completo (Acesso + Proxy/SNI) aplicado com sucesso!", "success");
      await renderProxyView();
    } catch (err) {
      showWebFeedback(`Erro ao aplicar perfil: ${err.message}`, true);
      toast(err.message, "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Salvar & Aplicar Tudo";
      }
    }
  }

  async function loadProxyLogs(silent = false) {
    try {
      const res = await api("/api/proxy/logs?limit=180");
      state.proxyLogs = res.entries || [];
      drawProxyLogs();
    } catch (err) {
      if (!silent) toast(err.message, "error");
    }
  }

  function drawProxyLogs() {
    const q = ($("proxy-logs-search")?.value || "").trim().toLowerCase();
    const filter = state.logFilter || "all";
    const tbody = $("proxy-logs-tbody");
    if (!tbody) return;
    const rows = state.proxyLogs.filter((e) => {
      if (filter === "denied" && e.action !== "DENIED") return false;
      if (filter === "sni" && e.method !== "HTTPS/SNI") return false;
      if (!q) return true;
      return `${e.username} ${e.group || ""} ${e.client_ip} ${e.url} ${e.result}`.toLowerCase().includes(q);
    });
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">Nenhum registro de acesso encontrado para os filtros selecionados.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map((e) => {
        const cls =
          e.action === "DENIED" ? "badge-drop" : e.action === "AUTH" ? "badge-reject" : "badge-accept";
        return `
        <tr>
          <td class="mono">${escapeHtml(e.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td><span class="badge ${cls}">${escapeHtml(e.action)}</span></td>
          <td class="mono"><strong>${escapeHtml(e.username)}</strong></td>
          <td><span class="badge badge-nat">${escapeHtml(e.group || "global")}</span></td>
          <td class="mono">${escapeHtml(e.client_ip)}</td>
          <td class="mono">${escapeHtml(e.method)}</td>
          <td class="mono rule-extra">${escapeHtml(e.url)}</td>
        </tr>`;
      })
      .join("");
  }

  // --- View: Rules ---

  async function renderRulesTable(tableName) {
    if (!tableName || !["filter", "nat", "mangle"].includes(tableName)) return;
    state.currentTable = tableName;
    document.querySelectorAll("#view-rules .seg-tab[data-table]").forEach((t) => {
      t.classList.toggle("active", t.dataset.table === tableName);
    });

    if (!state.interfaces.length) {
      const ov = await api("/api/overview");
      populateInterfaceSelects(ov.interfaces);
      updateRollbackUI(ov.firewall.rollback);
    }

    const data = await api(`/api/tables/${tableName}`);
    state.tableCache[tableName] = data;
    drawChains(data);
  }

  function drawChains(data) {
    const setsStrip = $("nft-sets-strip");
    if (setsStrip) {
      const sets = data.sets || [];
      if (sets.length) {
        setsStrip.classList.remove("hidden");
        setsStrip.innerHTML =
          `<span class="badge badge-accept" style="margin-right:4px">nftables inet · Sets O(1)</span>` +
          sets
            .map((s) => {
              const flags = (s.flags || []).join(",");
              return `<span class="pkg-cat-badge mono" title="flags: ${escapeHtml(flags || 'estático')}">@${escapeHtml(s.name)}: ${Number(s.count || 0)}</span>`;
            })
            .join("");
      } else {
        setsStrip.classList.add("hidden");
        setsStrip.innerHTML = "";
      }
    }

    const query = ($("rules-search").value || "").trim().toLowerCase();
    const targetFilter = state.ruleTargetFilter || "ALL";
    const container = $("chains-container");

    if (!data.chains.length) {
      container.innerHTML = `<div class="panel empty-state">Nenhuma chain encontrada nesta tabela.</div>`;
      return;
    }

    container.innerHTML = data.chains
      .map((chain) => {
        const maxPkts = Math.max(1, ...chain.rules.map((x) => Number(x.packets || 0)));
        const filteredRules = chain.rules.filter((r) => {
          const t = String(r.target || "").toUpperCase();
          if (targetFilter === "NAT") {
            if (!["DNAT", "SNAT", "MASQUERADE", "REDIRECT"].includes(t)) return false;
          } else if (targetFilter !== "ALL" && t !== targetFilter) {
            return false;
          }
          if (!query) return true;
          const hay = `${r.target} ${r.protocol} ${r.in_interface} ${r.out_interface} ${r.source} ${r.destination} ${r.extra} ${r.comment} ${r.spec}`.toLowerCase();
          return hay.includes(query);
        });

        const policyControl = chain.policy
          ? `
            <span class="badge ${targetBadgeClass(chain.policy)}">Policy: ${escapeHtml(chain.policy)}</span>
            <button class="btn btn-ghost btn-xs" data-toggle-policy="${escapeHtml(data.table)}:${escapeHtml(chain.name)}:${chain.policy === "ACCEPT" ? "DROP" : "ACCEPT"}">
              Alternar (${chain.policy === "ACCEPT" ? "DROP" : "ACCEPT"})
            </button>`
          : `<span class="badge badge-neutral">Custom (${chain.references ?? 0} refs)</span>
             <button class="btn btn-danger-outline btn-xs" data-delete-chain="${escapeHtml(data.table)}:${escapeHtml(chain.name)}">Excluir Chain</button>`;

        const rows = filteredRules.length
          ? filteredRules
              .map((r) => {
                const hitPct = Math.round((Number(r.packets || 0) / maxPkts) * 100);
                return `
              <tr>
                <td class="mono">${r.num}</td>
                <td><span class="badge ${targetBadgeClass(r.target)}">${escapeHtml(r.target)}</span></td>
                <td class="mono">${escapeHtml(r.protocol)}</td>
                <td class="mono">${escapeHtml(r.in_interface)} → ${escapeHtml(r.out_interface)}</td>
                <td class="mono">${escapeHtml(r.source)}</td>
                <td class="mono">${escapeHtml(r.destination)}</td>
                <td class="rule-extra">
                  <div class="mono">${escapeHtml(r.extra || "—")}</div>
                  ${r.comment ? `<span class="rule-comment"># ${escapeHtml(r.comment)}</span>` : ""}
                </td>
                <td class="mono">
                  <div>${r.packets} <span class="list-row-sub">(${formatBytes(r.bytes)})</span></div>
                  <div class="rule-hit-bar"><div class="rule-hit-fill" style="width:${hitPct}%"></div></div>
                </td>
                <td>
                  <div class="row-actions">
                    <button class="btn btn-ghost btn-xs" title="Mover para cima" data-move-rule="${escapeHtml(data.table)}:${escapeHtml(chain.name)}:${r.num}:${r.num - 1}" ${r.num <= 1 ? "disabled" : ""}>↑</button>
                    <button class="btn btn-ghost btn-xs" title="Mover para baixo" data-move-rule="${escapeHtml(data.table)}:${escapeHtml(chain.name)}:${r.num}:${r.num + 1}" ${r.num >= chain.rules.length ? "disabled" : ""}>↓</button>
                    <button class="btn btn-danger-outline btn-xs" title="Remover regra" data-delete-rule="${escapeHtml(data.table)}:${escapeHtml(chain.name)}:${r.num}">Excluir</button>
                  </div>
                </td>
              </tr>`;
              })
              .join("")
          : `<tr><td colspan="9" class="empty-state">${query || targetFilter !== "ALL" ? "Nenhuma regra corresponde ao filtro." : "Sem regras nesta chain."}</td></tr>`;

        return `
          <article class="chain-block">
            <div class="chain-header">
              <div class="chain-title-group">
                <span class="chain-name">${escapeHtml(chain.name)}</span>
                <span class="chain-stats mono">${chain.rules.length} regras · ${chain.packets} pkts · ${formatBytes(chain.bytes)}</span>
              </div>
              <div class="chain-actions">
                ${policyControl}
                <button class="btn btn-secondary btn-xs" data-quick-add="${escapeHtml(data.table)}:${escapeHtml(chain.name)}">+ Regra</button>
              </div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Target</th>
                    <th>Proto</th>
                    <th>In → Out</th>
                    <th>Origem</th>
                    <th>Destino</th>
                    <th>Opções / Comentário</th>
                    <th>Tráfego</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </article>`;
      })
      .join("");
  }

  // --- View: NAT ---

  async function renderNatView() {
    const [ov, natData] = await Promise.all([api("/api/overview"), api("/api/tables/nat")]);
    populateInterfaceSelects(ov.interfaces);
    updateRollbackUI(ov.firewall.rollback);

    const container = $("nat-rules-summary");
    const allRules = natData.chains.flatMap((c) =>
      c.rules.map((r) => ({ ...r, chain: c.name }))
    );

    if (!allRules.length) {
      container.innerHTML = `<div class="empty-state">Nenhuma regra NAT ativa. Use os formulários acima para configurar DNAT ou MASQUERADE.</div>`;
      return;
    }

    container.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Chain</th>
              <th>#</th>
              <th>Target</th>
              <th>Proto</th>
              <th>In → Out</th>
              <th>Origem → Destino</th>
              <th>Detalhes</th>
              <th>Tráfego</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${allRules
              .map(
                (r) => `
              <tr>
                <td class="mono">${escapeHtml(r.chain)}</td>
                <td class="mono">${r.num}</td>
                <td><span class="badge ${targetBadgeClass(r.target)}">${escapeHtml(r.target)}</span></td>
                <td class="mono">${escapeHtml(r.protocol)}</td>
                <td class="mono">${escapeHtml(r.in_interface)} → ${escapeHtml(r.out_interface)}</td>
                <td class="mono">${escapeHtml(r.source)} → ${escapeHtml(r.destination)}</td>
                <td class="mono rule-extra">${escapeHtml(r.extra || "—")}</td>
                <td class="mono">${r.packets} (${formatBytes(r.bytes)})</td>
                <td>
                  <button class="btn btn-danger-outline btn-xs" data-delete-rule="nat:${escapeHtml(r.chain)}:${r.num}">Excluir</button>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;
  }

  // --- View: Presets ---

  async function renderPresetsView() {
    const [ov, res] = await Promise.all([api("/api/overview"), api("/api/presets")]);
    populateInterfaceSelects(ov.interfaces);
    updateRollbackUI(ov.firewall.rollback);

    const ifOptions = ov.interfaces
      .map((i) => `<option value="${escapeHtml(i.name)}">${escapeHtml(i.name)} ${i.ipv4.length ? `(${escapeHtml(i.ipv4[0])})` : ""}</option>`)
      .join("");

    $("presets-grid").innerHTML = res.presets
      .map((p) => {
        const extraFields =
          p.id === "nat_router"
            ? `
            <div class="form-stack">
              <div class="field">
                <label>Interface WAN</label>
                <select id="preset-wan">${ifOptions}</select>
              </div>
              <div class="field">
                <label>Interface LAN (opcional)</label>
                <select id="preset-lan"><option value="">Qualquer</option>${ifOptions}</select>
              </div>
              <div class="field">
                <label>Sub-rede LAN (CIDR)</label>
                <input id="preset-cidr" type="text" placeholder="Ex: 10.10.20.0/24" />
              </div>
            </div>`
            : p.id === "secure_host"
            ? `<label class="checkbox-row"><input id="preset-allow-ssh" type="checkbox" checked /> <span>Permitir SSH (TCP/22)</span></label>`
            : "";

        return `
          <article class="preset-card">
            <div>
              <span class="preset-category">${escapeHtml(p.category)}</span>
              <h3>${escapeHtml(p.name)}</h3>
              <p>${escapeHtml(p.description)}</p>
            </div>
            ${extraFields}
            <button class="btn ${p.risk === "high" ? "btn-danger-outline" : "btn-primary"} btn-sm" data-apply-preset="${escapeHtml(p.id)}">
              Aplicar Template
            </button>
          </article>`;
      })
      .join("");
  }

  // --- View: Network ---

  async function renderNetworkView() {
    const data = await api("/api/network");
    populateInterfaceSelects(data.interfaces);
    $("network-ip-forward-toggle").checked = Boolean(data.system.ip_forward);

    const ipFwdBadge = $("ip-forward-badge");
    ipFwdBadge.textContent = `IP Forward: ${data.system.ip_forward ? "ATIVO" : "DESATIVADO"}`;
    ipFwdBadge.classList.toggle("on", Boolean(data.system.ip_forward));

    $("network-interfaces-table").innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Interface</th>
            <th>Estado</th>
            <th>IPv4</th>
            <th>IPv6</th>
            <th>MAC</th>
            <th>MTU</th>
          </tr>
        </thead>
        <tbody>
          ${data.interfaces
            .map(
              (i) => `
            <tr>
              <td class="mono"><strong>${escapeHtml(i.name)}</strong></td>
              <td><span class="badge ${i.state === "UP" ? "badge-accept" : "badge-neutral"}">${escapeHtml(i.state)}</span></td>
              <td class="mono">${escapeHtml(i.ipv4.join(", ") || "—")}</td>
              <td class="mono">${escapeHtml(i.ipv6.join(", ") || "—")}</td>
              <td class="mono">${escapeHtml(i.mac || "—")}</td>
              <td class="mono">${escapeHtml(i.mtu ?? "—")}</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;

    const routesTbody = $("routes-tbody");
    routesTbody.innerHTML = data.routes.length
      ? data.routes
          .map(
            (r) => `
          <tr>
            <td class="mono">${escapeHtml(r.dst)}</td>
            <td class="mono">${escapeHtml(r.gateway || "direta")}</td>
            <td class="mono">${escapeHtml(r.dev || "—")}</td>
            <td>${escapeHtml(r.scope || "global")}</td>
            <td>
              <button class="btn btn-danger-outline btn-xs"
                data-del-route="${escapeHtml(r.dst)}"
                data-del-gw="${escapeHtml(r.gateway || "")}"
                data-del-dev="${escapeHtml(r.dev || "")}">Remover</button>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-state">Nenhuma rota encontrada.</td></tr>`;

    state.connections = data.connections.entries || [];
    $("conntrack-meta").textContent = data.connections.available
      ? `${data.connections.total} conexões rastreadas (${data.connections.source}).`
      : data.connections.error || "Conntrack indisponível neste kernel.";
    drawConntrack();
  }

  function drawConntrack() {
    const q = ($("conntrack-search").value || "").trim().toLowerCase();
    const tbody = $("conntrack-tbody");
    const list = state.connections.filter((c) => {
      if (!q) return true;
      return `${c.protocol} ${c.state} ${c.src} ${c.sport} ${c.dst} ${c.dport} ${c.reply_src} ${c.reply_dst}`
        .toLowerCase()
        .includes(q);
    });
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Nenhuma conexão rastreada encontrada.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map(
        (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.protocol)}</td>
        <td><span class="badge badge-neutral">${escapeHtml(c.state)}</span></td>
        <td class="mono">${escapeHtml(c.src)}:${escapeHtml(c.sport)}</td>
        <td class="mono">${escapeHtml(c.dst)}:${escapeHtml(c.dport)}</td>
        <td class="mono">${escapeHtml(c.reply_src)} → ${escapeHtml(c.reply_dst)}</td>
      </tr>`
      )
      .join("");
  }

  // --- View: Backup & Snapshots ---

  async function renderBackupView() {
    const res = await api("/api/snapshots");
    const listEl = $("snapshots-list");
    if (!res.snapshots.length) {
      listEl.innerHTML = `<div class="empty-state">Nenhum snapshot criado ainda.</div>`;
    } else {
      listEl.innerHTML = res.snapshots
        .map(
          (s) => `
        <div class="list-row">
          <div class="list-row-meta">
            <strong class="mono">${escapeHtml(s.name)}</strong>
            <span class="list-row-sub">${escapeHtml(s.updated_at.replace("T", " ").slice(0, 19))} UTC · ${formatBytes(s.size)}</span>
          </div>
          <div class="action-row">
            <button class="btn btn-secondary btn-xs" data-restore-snap="${escapeHtml(s.name)}">Restaurar</button>
            <button class="btn btn-danger-outline btn-xs" data-delete-snap="${escapeHtml(s.name)}">Excluir</button>
          </div>
        </div>`
        )
        .join("");
    }
    if (!$("raw-editor").value.trim()) {
      const exp = await api("/api/export");
      $("raw-editor").value = exp.content;
    }
    await renderBackupHistory();
  }

  // --- View: Audit ---

  async function renderAuditView() {
    const [res, klogs] = await Promise.all([
      api("/api/audit?limit=150"),
      api("/api/network/kernel-logs?limit=100"),
    ]);

    $("kernel-logs-meta").textContent = klogs.available
      ? `${klogs.entries.length} eventos de pacotes encontrados via ${klogs.source}.`
      : klogs.error || "Logs do kernel indisponíveis neste ambiente.";

    const kTbody = $("kernel-logs-tbody");
    if (!klogs.entries || !klogs.entries.length) {
      kTbody.innerHTML = `<tr><td colspan="5" class="empty-state">${
        klogs.available
          ? "Nenhum pacote registrado por regras -j LOG ainda."
          : "Indisponível neste ambiente (em VM Debian / host Linux os logs aparecem automaticamente)."
      }</td></tr>`;
    } else {
      kTbody.innerHTML = klogs.entries
        .map(
          (k) => `
        <tr>
          <td class="mono">${escapeHtml(k.proto)}</td>
          <td class="mono">${escapeHtml(k.in_interface)} → ${escapeHtml(k.out_interface)}</td>
          <td class="mono">${escapeHtml(k.src)}${k.spt && k.spt !== "-" ? `:${escapeHtml(k.spt)}` : ""}</td>
          <td class="mono">${escapeHtml(k.dst)}${k.dpt && k.dpt !== "-" ? `:${escapeHtml(k.dpt)}` : ""}</td>
          <td class="mono rule-extra">${escapeHtml(k.raw)}</td>
        </tr>`
        )
        .join("");
    }

    const tbody = $("audit-tbody");
    if (!res.entries.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Sem registros de auditoria.</td></tr>`;
      return;
    }
    tbody.innerHTML = res.entries
      .map(
        (e) => `
      <tr>
        <td class="mono">${escapeHtml(e.timestamp.replace("T", " ").slice(0, 19))}</td>
        <td>${escapeHtml(e.actor)}</td>
        <td><span class="badge badge-neutral">${escapeHtml(e.action)}</span></td>
        <td class="mono">${escapeHtml(e.table || "—")}</td>
        <td><span class="badge ${e.status === "ok" ? "badge-accept" : e.status === "reverted" ? "badge-reject" : "badge-drop"}">${escapeHtml(e.status)}</span></td>
        <td class="mono rule-extra">${escapeHtml(e.details)}</td>
      </tr>`
      )
      .join("");
  }

  // --- Rule Modal Helpers ---

  function syncRuleModalChains(table, preselectChain = null) {
    const sel = $("rule-chain");
    const cached = state.tableCache[table]?.chains?.map((c) => c.name);
    const list = cached && cached.length ? cached : BUILTIN_CHAINS[table] || ["INPUT"];
    sel.innerHTML = list.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
    if (preselectChain && list.includes(preselectChain)) {
      sel.value = preselectChain;
    }

    // Add custom chains as optional jump targets
    const targetSel = $("rule-target");
    const builtinTargets = ["ACCEPT", "DROP", "REJECT", "LOG", "MASQUERADE", "DNAT", "SNAT", "RETURN"];
    const customChains = list.filter((c) => !(BUILTIN_CHAINS[table] || []).includes(c));
    const currentVal = targetSel.value;
    targetSel.innerHTML = [...builtinTargets, ...customChains]
      .map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`)
      .join("");
    if ([...targetSel.options].some((o) => o.value === currentVal)) {
      targetSel.value = currentVal;
    }
    updateRulePreview();
  }

  function updateRuleModalFieldVisibility() {
    const proto = $("rule-proto").value;
    const portsAllowed = proto === "tcp" || proto === "udp";
    $("rule-sport").disabled = !portsAllowed;
    $("rule-dport").disabled = !portsAllowed;
    if (!portsAllowed) {
      $("rule-sport").value = "";
      $("rule-dport").value = "";
    }

    const target = $("rule-target").value;
    $("rule-extra-dnat").classList.toggle("hidden", target !== "DNAT");
    $("rule-extra-snat").classList.toggle("hidden", target !== "SNAT");
    $("rule-extra-reject").classList.toggle("hidden", target !== "REJECT");
    $("rule-extra-log").classList.toggle("hidden", target !== "LOG");
    updateRulePreview();
  }

  function collectRulePayload() {
    const states = [...document.querySelectorAll('input[name="rule-state"]:checked')].map((el) => el.value);
    const pos = $("rule-position").value.trim();
    const burst = $("rule-burst").value.trim();
    return {
      table: $("rule-table").value,
      chain: $("rule-chain").value,
      position: pos ? Number(pos) : null,
      in_interface: $("rule-in-if").value || null,
      out_interface: $("rule-out-if").value || null,
      source: $("rule-src").value.trim() || null,
      destination: $("rule-dst").value.trim() || null,
      protocol: $("rule-proto").value,
      sport: $("rule-sport").value.trim() || null,
      dport: $("rule-dport").value.trim() || null,
      states,
      limit: $("rule-limit").value.trim() || null,
      limit_burst: burst ? Number(burst) : null,
      target: $("rule-target").value,
      to_destination: $("rule-to-dest").value.trim() || null,
      to_source: $("rule-to-src").value.trim() || null,
      reject_with: $("rule-reject-with").value || null,
      log_prefix: $("rule-log-prefix").value.trim() || null,
      comment: $("rule-comment").value.trim() || null,
      safe_mode: isSafeMode(),
    };
  }

  function updateRulePreview() {
    const p = collectRulePayload();
    const parts = ["iptables", "-t", p.table, p.position ? `-I ${p.chain} ${p.position}` : `-A ${p.chain}`];
    if (p.in_interface) parts.push(`-i ${p.in_interface}`);
    if (p.out_interface) parts.push(`-o ${p.out_interface}`);
    if (p.source) parts.push(`-s ${p.source}`);
    if (p.destination) parts.push(`-d ${p.destination}`);
    if (p.protocol !== "all") parts.push(`-p ${p.protocol}`);
    if (p.sport) parts.push(p.sport.includes(",") ? `-m multiport --sports ${p.sport}` : `--sport ${p.sport}`);
    if (p.dport) parts.push(p.dport.includes(",") ? `-m multiport --dports ${p.dport}` : `--dport ${p.dport}`);
    if (p.states.length) parts.push(`-m conntrack --ctstate ${p.states.join(",")}`);
    if (p.limit) parts.push(`-m limit --limit ${p.limit}${p.limit_burst ? ` --limit-burst ${p.limit_burst}` : ""}`);
    if (p.comment) parts.push(`-m comment --comment "${p.comment}"`);
    parts.push(`-j ${p.target}`);
    if (p.target === "DNAT" && p.to_destination) parts.push(`--to-destination ${p.to_destination}`);
    if (p.target === "SNAT" && p.to_source) parts.push(`--to-source ${p.to_source}`);
    if (p.target === "REJECT" && p.reject_with) parts.push(`--reject-with ${p.reject_with}`);
    if (p.target === "LOG" && p.log_prefix) parts.push(`--log-prefix "${p.log_prefix} "`);
    $("rule-cmd-preview").textContent = parts.join(" ");
  }

  function openRuleModal(table = state.currentTable, chain = null) {
    $("rule-form").reset();
    $("rule-table").value = table;
    syncRuleModalChains(table, chain);
    updateRuleModalFieldVisibility();
    $("modal-rule").classList.remove("hidden");
  }

  // --- Event Listeners ---

  function bindEvents() {
    // Login
    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("login-error");
      errEl.classList.add("hidden");
      try {
        await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            username: $("login-username").value.trim(),
            password: $("login-password").value,
          }),
        });
        const me = await api("/api/auth/me");
        showApp(me);
        toast("Sessão iniciada com sucesso.", "success");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    $("btn-logout").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      showLogin();
    });

    $("btn-dismiss-pw").addEventListener("click", () => {
      $("default-pw-banner").classList.add("hidden");
    });

    $("mobile-menu-btn").addEventListener("click", () => {
      $("sidebar").classList.toggle("open");
    });

    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("btn-refresh").addEventListener("click", () => loadView(state.currentView));

    // Save persistent
    const doSave = async () => {
      try {
        const res = await api("/api/save", { method: "POST" });
        toast(`Regras salvas em ${res.path} (${res.bytes} bytes).`, "success");
        if (state.currentView === "overview") await renderOverview();
        else {
          const btn = $("btn-save-persistent");
          btn.classList.remove("dirty");
          btn.textContent = "Salvar Regras";
        }
      } catch (err) {
        toast(err.message, "error");
      }
    };
    $("btn-save-persistent").addEventListener("click", doSave);
    $("btn-backup-save").addEventListener("click", doSave);

    // Rollback controls
    $("btn-rollback-confirm").addEventListener("click", async () => {
      try {
        await api("/api/rollback/confirm", { method: "POST" });
        updateRollbackUI({ pending: false });
        toast("Alteração confirmada permanentemente.", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-rollback-revert").addEventListener("click", async () => {
      try {
        await api("/api/rollback/revert", { method: "POST" });
        updateRollbackUI({ pending: false });
        toast("Regras revertidas para o estado anterior.", "info");
        await loadView(state.currentView);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Table tabs & search
    document.querySelectorAll("#view-rules .seg-tab[data-table]").forEach((tab) => {
      tab.addEventListener("click", () => renderRulesTable(tab.dataset.table));
    });

    $("rules-search").addEventListener("input", () => {
      if (state.tableCache[state.currentTable]) {
        drawChains(state.tableCache[state.currentTable]);
      }
    });

    $("conntrack-search").addEventListener("input", drawConntrack);

    // Open modals
    $("btn-open-rule-modal").addEventListener("click", () => openRuleModal(state.currentTable));
    $("btn-open-chain-modal").addEventListener("click", () => {
      $("chain-form").reset();
      $("chain-table").value = state.currentTable;
      $("modal-chain").classList.remove("hidden");
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => $(btn.dataset.closeModal).classList.add("hidden"));
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
      }
    });

    // Rule form live updates
    $("rule-table").addEventListener("change", (e) => syncRuleModalChains(e.target.value));
    $("rule-proto").addEventListener("change", updateRuleModalFieldVisibility);
    $("rule-target").addEventListener("change", updateRuleModalFieldVisibility);
    $("rule-form").addEventListener("input", updateRulePreview);
    $("rule-form").addEventListener("change", updateRulePreview);

    $("rule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = collectRulePayload();
        const res = await api("/api/rules", { method: "POST", body: JSON.stringify(payload) });
        $("modal-rule").classList.add("hidden");
        updateRollbackUI(res.rollback);
        toast("Regra adicionada com sucesso.", "success");
        await renderRulesTable(payload.table);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Chain form
    $("chain-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const table = $("chain-table").value;
        const name = $("chain-name").value.trim();
        await api("/api/chains", { method: "POST", body: JSON.stringify({ table, name }) });
        $("modal-chain").classList.add("hidden");
        toast(`Chain '${name}' criada em ${table}.`, "success");
        await renderRulesTable(table);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Zero counters & Flush
    $("btn-zero-counters").addEventListener("click", async () => {
      try {
        await api(`/api/counters/zero?table=${encodeURIComponent(state.currentTable)}`, { method: "POST" });
        toast(`Contadores zerados na tabela ${state.currentTable}.`, "info");
        await renderRulesTable(state.currentTable);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-flush-table").addEventListener("click", async () => {
      if (!confirm(`Limpar todas as regras da tabela '${state.currentTable}' e redefinir políticas para ACCEPT?`)) {
        return;
      }
      try {
        const res = await api("/api/flush", {
          method: "POST",
          body: JSON.stringify({
            table: state.currentTable,
            reset_policies_to_accept: true,
            safe_mode: isSafeMode(),
          }),
        });
        updateRollbackUI(res.rollback);
        toast(`Tabela '${state.currentTable}' limpa.`, "info");
        await renderRulesTable(state.currentTable);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // NAT forms
    $("port-forward-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/nat/port-forward", {
          method: "POST",
          body: JSON.stringify({
            in_interface: $("pf-iface").value || null,
            protocol: $("pf-proto").value,
            external_port: Number($("pf-ext-port").value),
            internal_ip: $("pf-int-ip").value.trim(),
            internal_port: Number($("pf-int-port").value),
            source: $("pf-source").value.trim() || null,
            add_forward_rule: $("pf-add-fwd").checked,
            comment: $("pf-comment").value.trim() || null,
          }),
        });
        $("port-forward-form").reset();
        $("pf-add-fwd").checked = true;
        toast("Redirecionamento DNAT criado com sucesso.", "success");
        await renderNatView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("masquerade-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/nat/masquerade", {
          method: "POST",
          body: JSON.stringify({
            wan_interface: $("masq-wan").value,
            lan_interface: $("masq-lan").value || null,
            lan_cidr: $("masq-cidr").value.trim() || null,
            enable_ip_forward: $("masq-ipfwd").checked,
            add_forward_rules: $("masq-fwd-rules").checked,
            comment: $("masq-comment").value.trim() || null,
          }),
        });
        toast("Regra MASQUERADE aplicada com sucesso.", "success");
        await renderNatView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-refresh-nat").addEventListener("click", renderNatView);

    // Network controls
    $("network-ip-forward-toggle").addEventListener("change", async (e) => {
      try {
        const res = await api("/api/network/ip-forward", {
          method: "PUT",
          body: JSON.stringify({ enabled: e.target.checked }),
        });
        toast(`IP Forwarding ${res.ip_forward ? "ativado" : "desativado"}.`, "success");
        await renderNetworkView();
      } catch (err) {
        e.target.checked = !e.target.checked;
        toast(err.message, "error");
      }
    });

    $("route-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/network/routes", {
          method: "POST",
          body: JSON.stringify({
            destination: $("route-dst").value.trim(),
            gateway: $("route-gw").value.trim() || null,
            device: $("route-dev").value || null,
          }),
        });
        $("route-form").reset();
        toast("Rota estática aplicada.", "success");
        await renderNetworkView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Snapshots & Raw editor
    $("snapshot-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const name = $("snapshot-name").value.trim();
        await api("/api/snapshots", { method: "POST", body: JSON.stringify({ name }) });
        $("snapshot-name").value = "";
        toast(`Snapshot '${name}' criado.`, "success");
        await renderBackupView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-raw-load").addEventListener("click", async () => {
      try {
        const exp = await api("/api/export");
        $("raw-editor").value = exp.content;
        toast("Regras atuais carregadas no editor.", "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-raw-validate").addEventListener("click", async () => {
      try {
        await api("/api/restore", {
          method: "POST",
          body: JSON.stringify({ content: $("raw-editor").value, dry_run: true, safe_mode: false }),
        });
        toast("Sintaxe válida! Pronto para aplicar.", "success");
      } catch (err) {
        toast(`Erro de validação: ${err.message}`, "error");
      }
    });

    $("btn-raw-apply").addEventListener("click", async () => {
      if (!confirm("Aplicar esta configuração completa com iptables-restore?")) return;
      try {
        const res = await api("/api/restore", {
          method: "POST",
          body: JSON.stringify({
            content: $("raw-editor").value,
            dry_run: false,
            safe_mode: isSafeMode(),
          }),
        });
        updateRollbackUI(res.rollback);
        toast("Configuração restaurada com sucesso.", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-backup-download").addEventListener("click", async () => {
      try {
        const exp = await api("/api/export");
        const blob = new Blob([exp.content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "fw-rules.v4";
        a.click();
        URL.revokeObjectURL(url);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-refresh-audit").addEventListener("click", renderAuditView);
    $("btn-refresh-klogs").addEventListener("click", renderAuditView);

    // 4-Port Zones & Dual-WAN Failover events
    $("zones-cards-grid").addEventListener("change", (e) => {
      if (e.target.classList.contains("zone-mode")) {
        const card = e.target.closest(".zone-card");
        const addrInput = card.querySelector(".zone-address");
        addrInput.disabled = e.target.value !== "static";
      }
    });

    $("btn-zones-autodetect").addEventListener("click", async () => {
      try {
        const res = await api("/api/zones/autodetect", { method: "POST" });
        const enriched = res.ports.map((p) => {
          const live = (res.available_interfaces || []).find((i) => i.name === p.interface);
          return {
            ...p,
            live_state: live ? live.state : "UNASSIGNED",
            live_ipv4: live ? live.ipv4 : [],
            live_mac: live ? live.mac : "",
          };
        });
        drawZonesCards(enriched, res.available_interfaces);
        toast("4 portas detectadas automaticamente. Revise e clique em 'Salvar e Aplicar Portas'.", "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("zones-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = collectZonesPayload();
        const res = await api("/api/zones", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        const rulesMsg = res.firewall_commands?.length
          ? ` (${res.firewall_commands.length} regras NAT/FORWARD aplicadas)`
          : "";
        toast(`Configuração das 4 portas salva e aplicada${rulesMsg}.`, "success");
        await renderZonesView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-failover-check").addEventListener("click", async () => {
      const btn = $("btn-failover-check");
      btn.disabled = true;
      btn.textContent = "Testando...";
      try {
        const foState = await api("/api/zones/failover/check?apply_switch=true", { method: "POST" });
        drawFailoverLive(foState);
        toast(
          foState.active_wan
            ? `Teste concluído — Link ativo: ${foState.active_wan}.`
            : "Teste concluído — Nenhum link WAN respondeu ao ping.",
          foState.active_wan ? "success" : "info"
        );
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Testar Links WAN Agora";
      }
    });

    // VLANs (802.1Q) events
    $("vlan-form").addEventListener("input", updateVlanPreview);
    $("vlan-form").addEventListener("change", updateVlanPreview);

    $("vlan-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/vlans", {
          method: "POST",
          body: JSON.stringify({
            parent_interface: $("vlan-parent").value,
            vlan_id: Number($("vlan-id").value),
            name: $("vlan-name").value.trim() || null,
            address: $("vlan-address").value.trim() || null,
            allow_internet: $("vlan-allow-internet").checked,
            isolate_internal: $("vlan-isolate-internal").checked,
            apply_firewall_rules: true,
          }),
        });
        toast(`VLAN ${res.vlan.ifname} (ID ${res.vlan.vlan_id}) criada e aplicada.`, "success");
        $("vlan-name").value = "";
        $("vlan-address").value = "";
        await renderVlansView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-vlan-sync").addEventListener("click", async () => {
      try {
        const res = await api("/api/vlans/sync-rules", { method: "POST" });
        toast(`Regras sincronizadas (${res.count} operações aplicadas).`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // DHCP Server events
    $("dhcp-pools-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = collectDhcpPoolsPayload();
        const res = await api("/api/dhcp/pools", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        toast((res.notes && res.notes.join(" ")) || "Configuração DHCP aplicada.", "success");
        await renderDhcpView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("dhcp-reservation-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/dhcp/reservations", {
          method: "POST",
          body: JSON.stringify({
            mac: $("resv-mac").value.trim(),
            ip: $("resv-ip").value.trim(),
            hostname: $("resv-hostname").value.trim() || null,
            comment: $("resv-comment").value.trim() || null,
          }),
        });
        $("dhcp-reservation-form").reset();
        toast("Reserva estática DHCP salva.", "success");
        await renderDhcpView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Host Monitor events
    $("hosts-search").addEventListener("input", drawHostsTable);
    $("hosts-filter").addEventListener("change", drawHostsTable);
    $("hosts-sort").addEventListener("change", drawHostsTable);
    $("hosts-ranking-mode").addEventListener("change", drawHostsRanking);
    $("hosts-live-toggle").addEventListener("change", () => {
      syncHostsPolling();
      if ($("hosts-live-toggle").checked) {
        renderHostsView().catch(() => {});
      }
    });
    $("btn-hosts-reset-traffic").addEventListener("click", async () => {
      if (!confirm("Zerar os contadores acumulados de Download e Upload de todos os hosts?")) return;
      try {
        await api("/api/hosts/traffic/reset", { method: "POST" });
        await renderHostsView();
        toast("Contadores de consumo zerados.", "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("btn-hosts-scan").addEventListener("click", async () => {
      const btn = $("btn-hosts-scan");
      btn.disabled = true;
      btn.textContent = "Verificando...";
      try {
        const data = await api("/api/hosts/scan", { method: "POST" });
        state.hosts = data.hosts || [];
        await renderHostsView();
        toast(`Verificação concluída: ${data.summary.online}/${data.summary.total} hosts online.`, "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Verificar Hosts (Ping)";
      }
    });

    // Unified Proxy, Captive Portal, MAC, Groups, Filters & Logs events
    document.querySelectorAll(".web-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchWebTab(btn.dataset.webTab));
    });

    document.querySelectorAll("[data-web-tab-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchWebTab(btn.dataset.webTabJump));
    });

    document.querySelectorAll("[data-select-web-mode]").forEach((btn) => {
      btn.addEventListener("click", () => applyWebModePreset(btn.dataset.selectWebMode));
    });

    $("btn-web-apply-all")?.addEventListener("click", saveAllWebSettings);

    $("ac-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await saveAccessControlSettings(e.currentTarget.querySelector('button[type="submit"]'));
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("ac-dns-filter-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await saveAccessControlSettings(e.currentTarget.querySelector('button[type="submit"]'));
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("ac-mac-search")?.addEventListener("input", drawAuthorizedMacs);

    $("btn-ac-mac-reset")?.addEventListener("click", () => {
      $("ac-mac-form").reset();
      $("ac-mac-enabled").checked = true;
    });

    $("ac-mac-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/access-control/macs", {
          method: "POST",
          body: JSON.stringify({
            mac: $("ac-mac-addr").value.trim(),
            label: $("ac-mac-label").value.trim() || null,
            group: $("ac-mac-group")?.value || "padrao",
            ip_hint: $("ac-mac-ip").value.trim() || null,
            enabled: $("ac-mac-enabled").checked,
          }),
        });
        $("ac-mac-form").reset();
        $("ac-mac-enabled").checked = true;
        toast("MAC autorizado e grupo aplicado com sucesso.", "success");
        await renderProxyView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-ac-sessions-refresh").addEventListener("click", renderProxyView);

    $("proxy-transparent-mode")?.addEventListener("change", () => {
      const portsRow = $("proxy-transparent-ports-row");
      if (portsRow) portsRow.classList.toggle("hidden", !$("proxy-transparent-mode").checked);
    });

    $("proxy-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await saveProxySettings(e.currentTarget.querySelector('button[type="submit"]'));
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("proxy-global-filter-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await saveProxySettings(e.currentTarget.querySelector('button[type="submit"]'));
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-proxy-test").addEventListener("click", async () => {
      const btn = $("btn-proxy-test");
      const box = $("proxy-test-result");
      const out = $("proxy-test-output");
      btn.disabled = true;
      btn.textContent = "Testando...";
      try {
        const res = await api("/api/proxy/test", { method: "POST" });
        box.classList.remove("hidden");
        if (res.ok) {
          const modeTxt = res.transparent_mode
            ? `SNI Transparente (${res.openssl_sni_supported ? "OpenSSL OK" : "sem OpenSSL"})`
            : `Explícito (${res.auth_challenge || "sem auth"})`;
          out.textContent = `OK! ${res.probe_target} → ${res.status_line} · ${modeTxt} · ${res.enabled_users} usuário(s) ativo(s)`;
          toast("Diagnóstico OK! Serviço Squid respondendo normalmente.", "success");
        } else {
          const detail = (res.issues || []).join(" | ") || res.status_line || "Proxy indisponível";
          out.textContent = `ATENÇÃO (${res.probe_target}): ${detail}`;
          toast("Proxy com pendência — veja o diagnóstico na tela.", "error");
        }
      } catch (err) {
        box.classList.remove("hidden");
        out.textContent = `Erro: ${err.message}`;
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Diagnosticar Proxy";
      }
    });

    $("btn-proxy-user-reset").addEventListener("click", () => {
      $("proxy-user-form").reset();
      $("pu-username").readOnly = false;
      $("pu-enabled").checked = true;
      $("proxy-user-form-title").textContent = "Novo Usuário";
    });

    $("proxy-user-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const pw = $("pu-password").value;
        await api("/api/proxy/users", {
          method: "POST",
          body: JSON.stringify({
            username: $("pu-username").value.trim(),
            password: pw ? pw : null,
            full_name: $("pu-fullname").value.trim() || null,
            group: $("pu-group").value,
            enabled: $("pu-enabled").checked,
            allowed_domains: splitLines($("pu-allowed").value),
            blocked_domains: splitLines($("pu-blocked").value),
          }),
        });
        $("proxy-user-form").reset();
        $("pu-username").readOnly = false;
        $("pu-enabled").checked = true;
        $("proxy-user-form-title").textContent = "Novo Usuário";
        toast("Usuário salvo e aplicado.", "success");
        await renderProxyView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-proxy-group-reset").addEventListener("click", () => {
      $("proxy-group-form").reset();
      $("pg-name").readOnly = false;
      document.querySelectorAll('input[name="proxy-group-cat"]').forEach((c) => (c.checked = false));
    });

    $("proxy-group-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const cats = [...document.querySelectorAll('input[name="proxy-group-cat"]:checked')].map((el) => el.value);
        await api("/api/proxy/groups", {
          method: "POST",
          body: JSON.stringify({
            name: $("pg-name").value.trim(),
            description: $("pg-desc").value.trim() || null,
            policy: $("pg-policy").value,
            blocked_categories: cats,
            allowed_domains: splitLines($("pg-allowed").value),
            blocked_domains: splitLines($("pg-blocked").value),
            time_window: $("pg-time").value.trim() || null,
          }),
        });
        $("proxy-group-form").reset();
        $("pg-name").readOnly = false;
        toast("Grupo de acesso salvo e aplicado.", "success");
        await renderProxyView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-proxy-cat-reset").addEventListener("click", () => {
      $("proxy-cat-form").reset();
      $("pc-id").readOnly = false;
    });

    $("proxy-cat-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/proxy/categories", {
          method: "POST",
          body: JSON.stringify({
            id: $("pc-id").value.trim(),
            label: $("pc-label").value.trim(),
            domains: splitLines($("pc-domains").value),
          }),
        });
        $("proxy-cat-form").reset();
        $("pc-id").readOnly = false;
        toast("Categoria salva e aplicada.", "success");
        await renderProxyView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.querySelectorAll(".qpill[data-log-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.logFilter = btn.dataset.logFilter || "all";
        document.querySelectorAll(".qpill[data-log-filter]").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        drawProxyLogs();
      });
    });

    $("proxy-logs-search")?.addEventListener("input", drawProxyLogs);
    $("proxy-logs-live")?.addEventListener("change", () => {
      syncHostsPolling();
      if ($("proxy-logs-live").checked) loadProxyLogs(true);
    });
    $("btn-proxy-logs-refresh")?.addEventListener("click", () => loadProxyLogs(false));

    // PRTG WAN & NIC Telemetry Dashboard events
    document.querySelectorAll(".traffic-win-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.trafficWindow = Number(btn.dataset.window || 300);
        document.querySelectorAll(".traffic-win-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        state.trafficHoverIdx = null;
        renderTrafficView().catch(() => {});
      });
    });

    $("traffic-live-toggle").addEventListener("change", () => {
      syncHostsPolling();
      if ($("traffic-live-toggle").checked) {
        renderTrafficView().catch(() => {});
      }
    });

    $("btn-traffic-reset").addEventListener("click", async () => {
      if (!confirm("Zerar o histórico e os contadores de sessão do monitoramento de WAN e placas?")) return;
      try {
        await api("/api/traffic/interfaces/reset", { method: "POST" });
        state.trafficHoverIdx = null;
        await renderTrafficView();
        toast("Histórico de tráfego zerado.", "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    const trafficCanvas = $("traffic-main-canvas");
    const trafficTooltip = $("traffic-chart-tooltip");
    trafficCanvas.addEventListener("mousemove", (e) => {
      const sensor = getSelectedTrafficSensor();
      const pts = sensor?.points || [];
      if (!pts.length) {
        trafficTooltip.classList.add("hidden");
        return;
      }
      const rect = trafficCanvas.getBoundingClientRect();
      const padLeft = 74;
      const padRight = 18;
      const plotW = Math.max(60, rect.width - padLeft - padRight);
      const relX = e.clientX - rect.left - padLeft;
      const ratio = Math.max(0, Math.min(1, relX / plotW));
      const idx = pts.length === 1 ? 0 : Math.round(ratio * (pts.length - 1));
      state.trafficHoverIdx = idx;
      drawPrtgMainChart(sensor);

      const p = pts[idx];
      const rxLbl = sensor.is_wan ? "Download" : "Entrada (RX)";
      const txLbl = sensor.is_wan ? "Upload" : "Saída (TX)";
      trafficTooltip.innerHTML = `
        <div class="mono"><strong>${escapeHtml(formatShortTime(p.ts))}</strong></div>
        <div class="prtg-tooltip-row mono"><span class="traffic-rx">↓ ${escapeHtml(rxLbl)}</span><strong>${escapeHtml(formatBitsPerSec(p.rx_bps))}</strong></div>
        <div class="prtg-tooltip-row mono"><span class="traffic-tx">↑ ${escapeHtml(txLbl)}</span><strong>${escapeHtml(formatBitsPerSec(p.tx_bps))}</strong></div>
        <div class="prtg-tooltip-row mono"><span>Total</span><span>${escapeHtml(formatBitsPerSec(Number(p.rx_bps || 0) + Number(p.tx_bps || 0)))}</span></div>
        <div class="prtg-tooltip-row mono"><span>Pacotes</span><span>${escapeHtml(Number((p.rx_pps || 0) + (p.tx_pps || 0)).toFixed(1))} pkt/s</span></div>`;
      trafficTooltip.classList.remove("hidden");

      const tipW = trafficTooltip.offsetWidth || 180;
      const leftPos = e.clientX - rect.left + 14 + tipW > rect.width
        ? Math.max(8, e.clientX - rect.left - tipW - 14)
        : e.clientX - rect.left + 14;
      const topPos = Math.max(8, Math.min(rect.height - 96, e.clientY - rect.top - 24));
      trafficTooltip.style.left = `${leftPos}px`;
      trafficTooltip.style.top = `${topPos}px`;
    });

    trafficCanvas.addEventListener("mouseleave", () => {
      state.trafficHoverIdx = null;
      trafficTooltip.classList.add("hidden");
      const sensor = getSelectedTrafficSensor();
      if (sensor) drawPrtgMainChart(sensor);
    });

    window.addEventListener("resize", () => {
      if (state.currentView === "traffic" && state.trafficData) {
        renderSelectedTrafficDetails();
        const grid = $("traffic-sensors-grid");
        (state.trafficData.interfaces || []).forEach((nic) => {
          const cv = grid?.querySelector(`canvas[data-spark-nic="${CSS.escape(nic.name)}"]`);
          drawPrtgSparkline(cv, nic.points || []);
        });
      }
    });

    // Delegated clicks for dynamic elements
    document.body.addEventListener("click", async (e) => {
      const openTrafficNic = e.target.closest("[data-open-traffic-nic]");
      if (openTrafficNic) {
        state.trafficSelected = openTrafficNic.dataset.openTrafficNic || "__wan_total__";
        state.trafficHoverIdx = null;
        switchView("traffic");
        return;
      }

      const selectTrafficNic = e.target.closest("[data-select-traffic-nic]");
      if (selectTrafficNic) {
        state.trafficSelected = selectTrafficNic.dataset.selectTrafficNic || "__wan_total__";
        state.trafficHoverIdx = null;
        document.querySelectorAll(".prtg-sensor-tab").forEach((b) => {
          b.classList.toggle("active", b.dataset.selectTrafficNic === state.trafficSelected);
        });
        document.querySelectorAll("#traffic-sensors-grid .prtg-sensor-card").forEach((c) => {
          c.classList.toggle("selected", c.dataset.selectTrafficNic === state.trafficSelected);
        });
        renderSelectedTrafficDetails();
        if (selectTrafficNic.classList.contains("prtg-sensor-card")) {
          $("traffic-chart-box")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
        return;
      }

      const allowMacBtn = e.target.closest("[data-allow-host-mac]");
      if (allowMacBtn) {
        const [mac, label, ipHint] = allowMacBtn.dataset.allowHostMac.split("|");
        const inlineGrp =
          allowMacBtn.closest(".host-quick-row")?.querySelector(".quick-mac-group-sel")?.value || "padrao";
        try {
          await api("/api/access-control/macs", {
            method: "POST",
            body: JSON.stringify({
              mac,
              label: label || `Host ${ipHint || mac}`,
              group: inlineGrp,
              ip_hint: ipHint || null,
              enabled: true,
            }),
          });
          toast(`MAC ${mac} liberado no grupo '${inlineGrp}'!`, "success");
          if (state.currentView === "proxy" || state.currentView === "access") await renderProxyView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const editMacBtn = e.target.closest("[data-edit-ac-mac]");
      if (editMacBtn && state.accessData) {
        const mac = editMacBtn.dataset.editAcMac;
        const rec = (state.accessData.allowed_macs || []).find((m) => m.mac === mac);
        if (rec) {
          $("ac-mac-addr").value = rec.mac;
          $("ac-mac-label").value = rec.label || "";
          $("ac-mac-ip").value = rec.ip_hint || "";
          if ($("ac-mac-group")) $("ac-mac-group").value = rec.group || "padrao";
          $("ac-mac-enabled").checked = rec.enabled !== false;
          $("ac-mac-addr").scrollIntoView({ behavior: "smooth", block: "center" });
        }
        return;
      }

      const delMacBtn = e.target.closest("[data-del-ac-mac]");
      if (delMacBtn) {
        const mac = delMacBtn.dataset.delAcMac;
        if (!confirm(`Remover o MAC '${mac}' da lista de autorizados?`)) return;
        try {
          await api(`/api/access-control/macs/${encodeURIComponent(mac)}`, { method: "DELETE" });
          toast(`MAC ${mac} removido.`, "info");
          await renderAccessView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const discPortalBtn = e.target.closest("[data-disconnect-portal]");
      if (discPortalBtn) {
        const ip = discPortalBtn.dataset.disconnectPortal;
        if (!confirm(`Desconectar sessão ativa do Portal Cativo para ${ip}?`)) return;
        try {
          await api(`/api/access-control/sessions/${encodeURIComponent(ip)}`, { method: "DELETE" });
          toast(`Sessão de ${ip} encerrada.`, "info");
          await renderAccessView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const editPUser = e.target.closest("[data-edit-puser]");
      if (editPUser && state.proxyData) {
        const u = (state.proxyData.users || []).find((x) => x.username === editPUser.dataset.editPuser);
        if (u) {
          $("pu-username").value = u.username;
          $("pu-username").readOnly = true;
          $("pu-password").value = "";
          $("pu-fullname").value = u.full_name || "";
          $("pu-group").value = u.group;
          $("pu-enabled").checked = Boolean(u.enabled);
          $("pu-allowed").value = (u.allowed_domains || []).join("\n");
          $("pu-blocked").value = (u.blocked_domains || []).join("\n");
          $("proxy-user-form-title").textContent = `Editando: ${u.username}`;
        }
        return;
      }

      const delPUser = e.target.closest("[data-del-puser]");
      if (delPUser) {
        const uname = delPUser.dataset.delPuser;
        if (!confirm(`Excluir usuário do proxy '${uname}'?`)) return;
        try {
          await api(`/api/proxy/users/${encodeURIComponent(uname)}`, { method: "DELETE" });
          toast(`Usuário '${uname}' removido.`, "info");
          await renderProxyView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const editPGroup = e.target.closest("[data-edit-pgroup]");
      if (editPGroup && state.proxyData) {
        const g = (state.proxyData.groups || []).find((x) => x.name === editPGroup.dataset.editPgroup);
        if (g) {
          $("pg-name").value = g.name;
          $("pg-name").readOnly = true;
          $("pg-desc").value = g.description || "";
          $("pg-policy").value = g.policy || "allow_except_blocked";
          $("pg-time").value = g.time_window || "";
          $("pg-allowed").value = (g.allowed_domains || []).join("\n");
          $("pg-blocked").value = (g.blocked_domains || []).join("\n");
          renderCategoryCheckboxes("proxy-group-cats", state.proxyData.categories, g.blocked_categories, "proxy-group-cat");
        }
        return;
      }

      const delPGroup = e.target.closest("[data-del-pgroup]");
      if (delPGroup) {
        const gname = delPGroup.dataset.delPgroup;
        if (!confirm(`Excluir o grupo '${gname}'?`)) return;
        try {
          await api(`/api/proxy/groups/${encodeURIComponent(gname)}`, { method: "DELETE" });
          toast(`Grupo '${gname}' removido.`, "info");
          await renderProxyView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const editPCat = e.target.closest("[data-edit-pcat]");
      if (editPCat && state.proxyData) {
        const cid = editPCat.dataset.editPcat;
        const cat = (state.proxyData.categories || {})[cid];
        if (cat) {
          $("pc-id").value = cid;
          $("pc-id").readOnly = true;
          $("pc-label").value = cat.label || cid;
          $("pc-domains").value = (cat.domains || []).join("\n");
        }
        return;
      }

      const delPCat = e.target.closest("[data-del-pcat]");
      if (delPCat) {
        const cid = delPCat.dataset.delPcat;
        if (!confirm(`Excluir categoria '${cid}'?`)) return;
        try {
          await api(`/api/proxy/categories/${encodeURIComponent(cid)}`, { method: "DELETE" });
          toast(`Categoria '${cid}' removida.`, "info");
          await renderProxyView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delResv = e.target.closest("[data-delete-resv]");
      if (delResv) {
        const mac = delResv.dataset.deleteResv;
        if (!confirm(`Remover reserva DHCP para MAC '${mac}'?`)) return;
        try {
          await api(`/api/dhcp/reservations/${encodeURIComponent(mac)}`, { method: "DELETE" });
          toast(`Reserva ${mac} removida.`, "info");
          await renderDhcpView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const pinHost = e.target.closest("[data-pin-host]");
      if (pinHost) {
        const [mac, ip, hostname] = pinHost.dataset.pinHost.split("|");
        try {
          await api("/api/dhcp/reservations", {
            method: "POST",
            body: JSON.stringify({ mac, ip, hostname: hostname || null, comment: "Fixado pelo Monitor de Hosts" }),
          });
          toast(`IP ${ip} fixado para o MAC ${mac}.`, "success");
          await renderHostsView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const blockHost = e.target.closest("[data-block-host]");
      if (blockHost) {
        const ip = blockHost.dataset.blockHost;
        if (!confirm(`Bloquear todo tráfego de saída (FORWARD) do host ${ip}?`)) return;
        try {
          await api(`/api/hosts/${encodeURIComponent(ip)}/block`, {
            method: "POST",
            body: JSON.stringify({ reason: "painel-hosts" }),
          });
          toast(`Host ${ip} bloqueado no firewall.`, "info");
          await renderHostsView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const unblockHost = e.target.closest("[data-unblock-host]");
      if (unblockHost) {
        const ip = unblockHost.dataset.unblockHost;
        try {
          await api(`/api/hosts/${encodeURIComponent(ip)}/block`, { method: "DELETE" });
          toast(`Host ${ip} desbloqueado.`, "success");
          await renderHostsView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delVlan = e.target.closest("[data-delete-vlan]");
      if (delVlan) {
        const ifname = delVlan.dataset.deleteVlan;
        if (!confirm(`Remover a interface VLAN '${ifname}' e suas regras associadas?`)) return;
        try {
          await api(`/api/vlans/${encodeURIComponent(ifname)}`, { method: "DELETE" });
          toast(`VLAN '${ifname}' removida.`, "info");
          await renderVlansView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const gotoBtn = e.target.closest("[data-goto]");
      if (gotoBtn) {
        switchView(gotoBtn.dataset.goto);
        return;
      }

      const quickAdd = e.target.closest("[data-quick-add]");
      if (quickAdd) {
        const [tbl, ch] = quickAdd.dataset.quickAdd.split(":");
        openRuleModal(tbl, ch);
        return;
      }

      const togglePolicy = e.target.closest("[data-toggle-policy]");
      if (togglePolicy) {
        const [tbl, ch, policy] = togglePolicy.dataset.togglePolicy.split(":");
        if (!confirm(`Alterar política padrão de ${tbl}/${ch} para ${policy}?`)) return;
        try {
          const res = await api("/api/policies", {
            method: "PUT",
            body: JSON.stringify({
              table: tbl,
              chain: ch,
              policy,
              ensure_anti_lockout: true,
              safe_mode: isSafeMode(),
            }),
          });
          updateRollbackUI(res.rollback);
          const extra = res.anti_lockout_added?.length
            ? ` (Anti-lockout aplicado: ${res.anti_lockout_added.length} regras)`
            : "";
          toast(`Política ${tbl}/${ch} alterada para ${policy}.${extra}`, "success");
          await loadView(state.currentView);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delRule = e.target.closest("[data-delete-rule]");
      if (delRule) {
        const [tbl, ch, num] = delRule.dataset.deleteRule.split(":");
        try {
          const res = await api(
            `/api/rules/${encodeURIComponent(tbl)}/${encodeURIComponent(ch)}/${num}?safe_mode=${isSafeMode()}`,
            { method: "DELETE" }
          );
          updateRollbackUI(res.rollback);
          toast(`Regra #${num} removida de ${tbl}/${ch}.`, "info");
          await loadView(state.currentView);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const moveRule = e.target.closest("[data-move-rule]");
      if (moveRule && !moveRule.disabled) {
        const [tbl, ch, fromNum, toNum] = moveRule.dataset.moveRule.split(":");
        try {
          await api("/api/rules/move", {
            method: "POST",
            body: JSON.stringify({
              table: tbl,
              chain: ch,
              from_num: Number(fromNum),
              to_num: Number(toNum),
            }),
          });
          await renderRulesTable(tbl);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delChain = e.target.closest("[data-delete-chain]");
      if (delChain) {
        const [tbl, name] = delChain.dataset.deleteChain.split(":");
        if (!confirm(`Excluir a chain '${name}' da tabela '${tbl}'?`)) return;
        try {
          await api(`/api/chains/${encodeURIComponent(tbl)}/${encodeURIComponent(name)}`, {
            method: "DELETE",
          });
          toast(`Chain '${name}' excluída.`, "info");
          await renderRulesTable(tbl);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const applyPreset = e.target.closest("[data-apply-preset]");
      if (applyPreset) {
        const presetId = applyPreset.dataset.applyPreset;
        const payload = {
          preset_id: presetId,
          safe_mode: isSafeMode(),
        };
        if (presetId === "nat_router") {
          payload.wan_interface = $("preset-wan")?.value || null;
          payload.lan_interface = $("preset-lan")?.value || null;
          payload.lan_cidr = $("preset-cidr")?.value.trim() || null;
        } else if (presetId === "secure_host") {
          payload.allow_ssh = Boolean($("preset-allow-ssh")?.checked);
        }
        try {
          const res = await api("/api/presets/apply", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          updateRollbackUI(res.rollback);
          toast(`Template '${presetId}' aplicado (${res.applied.length} operações).`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delRoute = e.target.closest("[data-del-route]");
      if (delRoute) {
        const params = new URLSearchParams({ destination: delRoute.dataset.delRoute });
        if (delRoute.dataset.delGw) params.set("gateway", delRoute.dataset.delGw);
        if (delRoute.dataset.delDev) params.set("device", delRoute.dataset.delDev);
        try {
          await api(`/api/network/routes?${params.toString()}`, { method: "DELETE" });
          toast("Rota removida.", "info");
          await renderNetworkView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const restoreSnap = e.target.closest("[data-restore-snap]");
      if (restoreSnap) {
        const name = restoreSnap.dataset.restoreSnap;
        if (!confirm(`Restaurar snapshot '${name}'?`)) return;
        try {
          const res = await api(
            `/api/snapshots/${encodeURIComponent(name)}/restore?safe_mode=${isSafeMode()}`,
            { method: "POST" }
          );
          updateRollbackUI(res.rollback);
          toast(`Snapshot '${name}' restaurado.`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delSnap = e.target.closest("[data-delete-snap]");
      if (delSnap) {
        const name = delSnap.dataset.deleteSnap;
        if (!confirm(`Excluir snapshot '${name}'?`)) return;
        try {
          await api(`/api/snapshots/${encodeURIComponent(name)}`, { method: "DELETE" });
          toast(`Snapshot '${name}' excluído.`, "info");
          await renderBackupView();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });
  }

  // ============================================================
  // FW v3.0 — Health, IPS, QoS, VPN, System, Backup, Theme, Ctrl+K
  // ============================================================

  function healthBarClass(pct) {
    const n = Number(pct || 0);
    if (n >= 85) return "crit";
    if (n >= 65) return "warn";
    return "ok";
  }

  function formatUptime(seconds) {
    const s = Number(seconds || 0);
    if (!s) return "—";
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
  }

  function renderOverviewHealthStrip(health, ipsSummary, vpnSummary) {
    const el = $("overview-health-strip");
    if (!el || !health) return;
    const cpu = Number(health.cpu_pct || 0);
    const ram = Number(health.memory?.pct || 0);
    const disk = Number(health.disk?.pct || 0);
    const ct = Number(health.conntrack?.pct || 0);
    const ipsTxt = ipsSummary?.enabled ? `ATIVO (${ipsSummary.banned_count} bans)` : "Inativo";
    const vpnTxt = vpnSummary?.enabled ? `${vpnSummary.connected_peers}/${vpnSummary.total_peers} online` : "Inativa";

    el.innerHTML = `
      <div class="health-card">
        <div class="health-card-top"><span>CPU</span><strong>${cpu.toFixed(1)}%</strong></div>
        <div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(cpu)}" style="width:${Math.min(100, cpu)}%"></div></div>
        <small class="panel-subtitle">Load: ${(health.load_avg || []).map((v) => Number(v).toFixed(2)).join(" / ")}</small>
      </div>
      <div class="health-card">
        <div class="health-card-top"><span>Memória RAM</span><strong>${ram.toFixed(1)}%</strong></div>
        <div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(ram)}" style="width:${Math.min(100, ram)}%"></div></div>
        <small class="panel-subtitle">${health.memory?.used_mb || 0} / ${health.memory?.total_mb || 0} MB</small>
      </div>
      <div class="health-card">
        <div class="health-card-top"><span>Disco /</span><strong>${disk.toFixed(1)}%</strong></div>
        <div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(disk)}" style="width:${Math.min(100, disk)}%"></div></div>
        <small class="panel-subtitle">${health.disk?.used_gb || 0} / ${health.disk?.total_gb || 0} GB</small>
      </div>
      <div class="health-card">
        <div class="health-card-top"><span>Conntrack</span><strong>${health.conntrack?.available ? ct.toFixed(1) + "%" : "—"}</strong></div>
        <div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(ct)}" style="width:${Math.min(100, ct)}%"></div></div>
        <small class="panel-subtitle">${health.conntrack?.count || 0} / ${health.conntrack?.max || 0}</small>
      </div>
      <div class="health-card" style="cursor:pointer" data-goto="ips">
        <div class="health-card-top"><span>IPS / Ameaças</span><strong>${ipsSummary?.drops_total || 0}</strong></div>
        <small class="panel-subtitle">${escapeHtml(ipsTxt)} · drops acumulados</small>
      </div>
      <div class="health-card" style="cursor:pointer" data-goto="vpn">
        <div class="health-card-top"><span>VPN WireGuard</span><strong>${escapeHtml(vpnTxt)}</strong></div>
        <small class="panel-subtitle">Uptime: ${escapeHtml(formatUptime(health.uptime_seconds))}</small>
      </div>
    `;
  }

  // --- View: IPS & Threat Defense ---

  async function renderIpsView() {
    const data = await api("/api/ips");
    state.ipsData = data;
    const cfg = data.config || {};
    const totals = data.totals || {};
    const drops = totals.drops || {};

    $("ips-kpi-state").textContent = cfg.enabled ? "ATIVO" : "DESATIVADO";
    $("ips-kpi-ipset").textContent = (data.nft_sets_available ?? data.ipset_available) ? "nftables sets O(1)" : "nft ausente";
    $("ips-kpi-bans").textContent = String(totals.banned_count || 0);
    $("ips-kpi-feeds").textContent = String((totals.feed_entries || 0) + (totals.geoip_entries || 0));
    $("ips-kpi-drops").textContent = String(drops.total || 0);

    $("ips-enabled").checked = Boolean(cfg.enabled);
    $("ips-drop-invalid").checked = cfg.drop_invalid !== false;
    $("ips-anti-scan").checked = cfg.anti_scan_enabled !== false;
    $("ips-anti-syn").checked = cfg.anti_syn_flood_enabled !== false;
    $("ips-autoban-login").checked = cfg.auto_ban_login_failures !== false;
    $("ips-autoban-ttl").value = cfg.auto_ban_ttl_minutes || 60;
    $("ips-syn-limit").value = cfg.syn_rate_limit || "60/sec";
    $("ips-icmp-limit").value = cfg.icmp_rate_limit || "15/sec";
    $("ips-whitelist").value = (cfg.whitelist_cidrs || []).join(", ");
    $("ips-geoip-enabled").checked = Boolean(cfg.geoip_enabled);
    $("ips-custom-feeds").value = (cfg.custom_feed_urls || []).join("\n");
    $("ips-last-feed-update").textContent = cfg.last_feed_update
      ? `Atualizado: ${new Date(cfg.last_feed_update).toLocaleString("pt-BR")}`
      : "Nunca atualizado";

    const enabledFeeds = new Set(cfg.enabled_feeds || []);
    const feedStats = data.feed_stats || {};
    $("ips-feeds-grid").innerHTML = (data.builtin_feeds || [])
      .map((f) => {
        const st = feedStats[f.id];
        const countTxt = st ? ` · ${st.count} entradas` : "";
        return `
        <label class="feed-card">
          <input type="checkbox" name="ips-feed" value="${escapeHtml(f.id)}" ${enabledFeeds.has(f.id) ? "checked" : ""} />
          <div class="feed-card-body">
            <strong>${escapeHtml(f.label)}${escapeHtml(countTxt)}</strong>
            <span>${escapeHtml(f.description)}</span>
          </div>
        </label>`;
      })
      .join("");

    const blockedCountries = new Set(cfg.geoip_blocked_countries || []);
    const geoStats = data.geoip_stats || {};
    $("ips-geoip-grid").innerHTML = (data.geoip_countries || [])
      .map((c) => {
        const st = geoStats[c.code];
        const suffix = st ? ` (${st.count})` : "";
        return `
        <label class="country-pill">
          <input type="checkbox" name="ips-geoip-country" value="${escapeHtml(c.code)}" ${blockedCountries.has(c.code) ? "checked" : ""} />
          <span>${escapeHtml(c.code)} — ${escapeHtml(c.name)}${escapeHtml(suffix)}</span>
        </label>`;
      })
      .join("");

    const bans = data.banned_ips || [];
    $("ips-bans-tbody").innerHTML = bans.length
      ? bans
          .map(
            (b) => `
          <tr>
            <td class="mono">${escapeHtml(b.ip)}</td>
            <td><span class="badge badge-neutral">${escapeHtml(b.source || "manual")}</span></td>
            <td>${escapeHtml(b.reason || "—")}</td>
            <td class="mono">${b.expires_at ? escapeHtml(new Date(b.expires_at).toLocaleString("pt-BR")) : "Permanente"}</td>
            <td><button class="btn btn-ghost btn-xs" data-ips-unban="${escapeHtml(b.ip)}">Desbanir</button></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Nenhum IP banido no momento.</td></tr>`;
  }

  // --- View: QoS ---

  async function renderQosView() {
    const data = await api("/api/qos");
    state.qosData = data;
    const cfg = data.config || {};
    $("qos-enabled").checked = Boolean(cfg.enabled);
    $("qos-voip").checked = cfg.voip_priority !== false;
    $("qos-qdisc").value = cfg.qdisc || "fq_codel";
    $("qos-total-dl").value = cfg.total_download_mbps ?? 100;
    $("qos-total-ul").value = cfg.total_upload_mbps ?? 50;
    if (cfg.wan_interface) $("qos-wan-if").value = cfg.wan_interface;
    if (cfg.lan_interface) $("qos-lan-if").value = cfg.lan_interface;

    const prioLabels = data.priority_labels || {};
    const rules = cfg.rules || [];
    $("qos-rules-tbody").innerHTML = rules.length
      ? rules
          .map(
            (r) => `
          <tr>
            <td><strong>${escapeHtml(r.name)}</strong></td>
            <td class="mono">${escapeHtml(r.target_cidr)}</td>
            <td class="mono">${escapeHtml(r.download_mbps)} Mbps</td>
            <td class="mono">${escapeHtml(r.upload_mbps)} Mbps</td>
            <td><span class="prio-pill prio-${escapeHtml(r.priority)}">${escapeHtml(prioLabels[r.priority] || "P" + r.priority)}</span></td>
            <td><button class="btn btn-danger btn-xs" data-qos-del="${escapeHtml(r.id)}">Remover</button></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">Nenhuma regra por host/sub-rede cadastrada.</td></tr>`;

    const preview = (data.command_preview || []).join("\n") || "# QoS desativado.";
    const stats = [data.live_stats?.wan, data.live_stats?.lan].filter(Boolean).join("\n\n");
    $("qos-cmd-preview").textContent = stats ? `${preview}\n\n# --- Status ao vivo ---\n${stats}` : preview;
  }

  // --- View: VPN WireGuard ---

  async function renderVpnView() {
    const data = await api("/api/vpn");
    state.vpnData = data;
    const cfg = data.config || {};
    const peers = data.peers || [];

    $("vpn-kpi-state").textContent = cfg.enabled ? "ATIVA" : "INATIVA";
    $("vpn-kpi-bin").textContent = data.wireguard_available ? "wg/wg-quick ok" : "aguardando pacote wg";
    $("vpn-kpi-total").textContent = String(peers.length);
    $("vpn-kpi-online").textContent = String(data.connected_peers || 0);
    $("vpn-kpi-port").textContent = String(cfg.listen_port || 51820);
    $("vpn-kpi-cidr").textContent = cfg.address_cidr || "10.8.0.1/24";

    $("vpn-enabled").checked = Boolean(cfg.enabled);
    $("vpn-endpoint").value = cfg.endpoint_host || "";
    $("vpn-port").value = cfg.listen_port || 51820;
    $("vpn-cidr").value = cfg.address_cidr || "10.8.0.1/24";
    $("vpn-dns").value = cfg.dns_servers || "1.1.1.1, 8.8.8.8";
    $("vpn-lan-subnets").value = (cfg.allowed_lan_subnets || []).join(", ");
    $("vpn-pubkey").value = cfg.server_public_key || "";

    $("vpn-peers-tbody").innerHTML = peers.length
      ? peers
          .map(
            (p) => `
          <tr>
            <td><strong>${escapeHtml(p.name)}</strong><br><small class="mono" style="color:var(--text-muted)">${p.full_tunnel ? "Full Tunnel" : "Split Tunnel"}</small></td>
            <td class="mono">${escapeHtml(p.tunnel_ip)}/32</td>
            <td><span class="badge ${p.connected ? "badge-accept" : p.enabled ? "badge-neutral" : "badge-drop"}">${p.connected ? "ONLINE" : p.enabled ? "OFFLINE" : "PAUSADO"}</span></td>
            <td class="mono">${p.last_handshake ? escapeHtml(new Date(p.last_handshake).toLocaleString("pt-BR")) : "—"}${p.endpoint ? `<br><small>${escapeHtml(p.endpoint)}</small>` : ""}</td>
            <td class="mono">↓ ${formatBytes(p.rx_bytes)}<br>↑ ${formatBytes(p.tx_bytes)}</td>
            <td class="action-row">
              <button class="btn btn-primary btn-xs" data-vpn-qr="${escapeHtml(p.id)}">QR / .conf</button>
              <button class="btn btn-ghost btn-xs" data-vpn-toggle="${escapeHtml(p.id)}" data-vpn-next="${p.enabled ? "false" : "true"}">${p.enabled ? "Pausar" : "Ativar"}</button>
              <button class="btn btn-danger btn-xs" data-vpn-del="${escapeHtml(p.id)}">Excluir</button>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">Nenhum peer WireGuard cadastrado.</td></tr>`;
  }

  // --- View: System, Watchdog, Alerts, Diagnostics ---

  function renderSparklineSvg(title, samples, key, color, unit = "%") {
    const vals = samples.map((s) => Number(s[key] || 0));
    const latest = vals.length ? vals[vals.length - 1] : 0;
    const maxVal = unit === "%" ? 100 : Math.max(1, ...vals);
    const w = 320;
    const h = 80;
    let d = "";
    if (vals.length > 1) {
      d = vals
        .map((v, i) => {
          const x = (i / (vals.length - 1)) * w;
          const y = h - (Math.min(maxVal, v) / maxVal) * (h - 10) - 4;
          return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");
    }
    return `
      <div class="sparkline-box">
        <div class="health-card-top"><span>${escapeHtml(title)}</span><strong>${latest.toFixed(1)}${escapeHtml(unit)}</strong></div>
        <svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
          ${d ? `<path d="${d}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linecap="round" />` : `<text x="50%" y="50%" text-anchor="middle" fill="var(--text-muted)" font-size="11">Aguardando amostras…</text>`}
        </svg>
      </div>`;
  }

  async function renderSystemView() {
    const [health, hist, alerts] = await Promise.all([
      api("/api/system/health"),
      api(`/api/system/history?hours=${state.sysHours}`),
      api("/api/system/alerts"),
    ]);

    const tempTxt = health.temperature_c != null ? ` · Temp: ${health.temperature_c}°C` : "";
    const lockedCount = health.login_throttle?.locked_clients?.length || 0;
    $("sys-uptime-label").textContent = `Uptime: ${formatUptime(health.uptime_seconds)} · Load: ${(health.load_avg || []).map((v) => Number(v).toFixed(2)).join(" / ")} · ${health.cpu_count || 1} vCPU${tempTxt}${lockedCount ? ` · ${lockedCount} IP(s) em lockout` : ""}`;

    const cpu = Number(health.cpu_pct || 0);
    const ram = Number(health.memory?.pct || 0);
    const disk = Number(health.disk?.pct || 0);
    const ct = Number(health.conntrack?.pct || 0);
    $("sys-health-grid").innerHTML = `
      <div class="health-card"><div class="health-card-top"><span>CPU</span><strong>${cpu.toFixed(1)}%</strong></div><div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(cpu)}" style="width:${Math.min(100, cpu)}%"></div></div></div>
      <div class="health-card"><div class="health-card-top"><span>RAM (${health.memory?.used_mb || 0}/${health.memory?.total_mb || 0} MB)</span><strong>${ram.toFixed(1)}%</strong></div><div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(ram)}" style="width:${Math.min(100, ram)}%"></div></div></div>
      <div class="health-card"><div class="health-card-top"><span>Disco (${health.disk?.used_gb || 0}/${health.disk?.total_gb || 0} GB)</span><strong>${disk.toFixed(1)}%</strong></div><div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(disk)}" style="width:${Math.min(100, disk)}%"></div></div></div>
      <div class="health-card"><div class="health-card-top"><span>Conntrack (${health.conntrack?.count || 0}/${health.conntrack?.max || 0})</span><strong>${health.conntrack?.available ? ct.toFixed(1) + "%" : "—"}</strong></div><div class="health-bar-track"><div class="health-bar-fill ${healthBarClass(ct)}" style="width:${Math.min(100, ct)}%"></div></div></div>
    `;

    $("sys-services-grid").innerHTML = (health.services || [])
      .map(
        (s) => `
      <div class="svc-chip">
        <span><span class="svc-dot ${escapeHtml(s.state)}"></span>${escapeHtml(s.label)}</span>
        <span class="badge ${s.state === "active" ? "badge-accept" : "badge-neutral"}">${escapeHtml(s.state)}</span>
      </div>`
      )
      .join("");

    const samples = hist.samples || [];
    $("sys-history-charts").innerHTML =
      renderSparklineSvg("Histórico de CPU", samples, "cpu_pct", "var(--accent)", "%") +
      renderSparklineSvg("Histórico de RAM", samples, "ram_pct", "var(--cyan)", "%");

    const tlsBadge = health.tls_enabled ? "HTTPS (TLS) ATIVO neste painel." : "HTTPS opcional: defina FIREWALL_TLS=1 em /etc/fw/fw.env e reinicie o serviço fw.";
    $("sys-tls-info").textContent = tlsBadge;

    const ac = alerts.config || {};
    $("al-enabled").checked = Boolean(ac.enabled);
    $("al-watchdog").checked = ac.watchdog_enabled !== false;
    $("al-interval").value = ac.watchdog_interval_seconds || 60;
    $("al-webhook").value = ac.webhook_url || "";
    $("al-tg-token").value = "";
    $("al-tg-token").placeholder = ac.has_telegram_token ? "Token salvo (vazio mantém)" : "123456:ABC-DEF...";
    $("al-tg-chat").value = ac.telegram_chat_id || "";
    $("al-smtp-host").value = ac.smtp_host || "";
    $("al-smtp-user").value = ac.smtp_user || "";
    $("al-smtp-to").value = ac.smtp_to || "";
    $("al-cpu").value = ac.cpu_threshold_pct || 90;
    $("al-ram").value = ac.ram_threshold_pct || 90;
    $("al-ct").value = ac.conntrack_threshold_pct || 85;

    const alLog = alerts.log || [];
    $("alerts-log-tbody").innerHTML = alLog.length
      ? alLog
          .map(
            (a) => `
          <tr>
            <td class="mono">${escapeHtml(new Date(a.ts).toLocaleString("pt-BR"))}</td>
            <td><span class="badge badge-neutral">${escapeHtml(a.kind)}</span></td>
            <td><strong>${escapeHtml(a.title)}</strong></td>
            <td>${escapeHtml(a.message)}</td>
            <td class="mono">${escapeHtml(a.channels)}</td>
            <td><span class="badge ${a.status === "sent" ? "badge-accept" : a.status === "error" ? "badge-drop" : "badge-neutral"}">${escapeHtml(a.status)}</span></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">Nenhum alerta registrado ainda.</td></tr>`;
  }

  // --- Theme & Command Palette (Ctrl+K) ---

  function applySavedTheme() {
    const saved = localStorage.getItem("fw_theme_v4") || "light";
    document.documentElement.dataset.theme = saved;
    if (localStorage.getItem("fw_rail_collapsed") === "1") {
      document.body.classList.add("sidebar-collapsed");
    }
  }

  function toggleTheme() {
    const cur = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    const next = cur === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("fw_theme_v4", next);
    toast(`Tema alterado para ${next === "light" ? "Enterprise Claro" : "SOC Escuro"}.`, "info");
  }

  function buildCmdkCatalog() {
    const items = Object.entries(VIEW_TITLES)
      .filter(([k]) => k !== "access")
      .map(([k, label]) => ({
        label: `Ir para: ${label}`,
        hint: "Navegação",
        run: () => switchView(k),
      }));
    items.push(
      { label: "Ação: Salvar Regras Persistentes", hint: "IPTables", run: () => $("btn-save-persistent")?.click() },
      { label: "Ação: Alternar Tema Claro / Escuro", hint: "Aparência", run: toggleTheme },
      { label: "Ação: Exportar Backup Completo (.json)", hint: "Backup", run: () => downloadFullBackup() },
      { label: "Ação: Executar Watchdog de Serviços", hint: "Sistema", run: () => runWatchdogNow() },
      { label: "Ação: Validar Suricata (-T)", hint: "Suricata", run: () => { switchView("ids"); switchIdsTab("diag"); runIdsTest(); } },
      { label: "Ação: Hot Reload do Suricata", hint: "Suricata", run: () => runSuricataHotReload() },
      { label: "Ação: Ver Alertas SIEM (Suricata)", hint: "Suricata", run: () => { switchView("ids"); switchIdsTab("alerts"); } },
      { label: "Ação: Ver Eventos EVE (DNS/HTTP/TLS)", hint: "Suricata", run: () => { switchView("ids"); switchIdsTab("events"); } },
      { label: "Ação: Bloquear Apps L7 & DNSBL", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("l7"); } },
      { label: "Ação: Gerenciar CrowdSec & Bouncer", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("crowdsec"); } },
      { label: "Ação: Explorar Logs Forenses Zeek", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("zeek"); } },
      { label: "Ação: Configurar SIEM (Graylog / Wazuh)", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("siem"); } },
      { label: "Ação: Configurar ZTNA (LDAP / Active Directory)", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("ztna"); } },
      { label: "Ação: Configurar SSL Bump Seletivo & CA GPO", hint: "NGFW", run: () => { switchView("ngfw"); switchNgfwTab("sslbump"); } },
      { label: "Ação: Ver / Instalar Pacotes do Firewall", hint: "Sistema", run: () => switchView("packages") },
      { label: "Ação: Alterar Senha do Admin", hint: "Segurança", run: () => switchView("system") }
    );
    return items;
  }

  function renderCmdkList(query = "") {
    const q = query.trim().toLowerCase();
    const all = buildCmdkCatalog();
    state.cmdkItems = q ? all.filter((i) => i.label.toLowerCase().includes(q) || i.hint.toLowerCase().includes(q)) : all;
    state.cmdkActiveIdx = 0;
    const list = $("cmdk-list");
    list.innerHTML = state.cmdkItems.length
      ? state.cmdkItems
          .map(
            (i, idx) => `
          <button type="button" class="cmdk-item ${idx === 0 ? "active" : ""}" data-cmdk-idx="${idx}">
            <span>${escapeHtml(i.label)}</span>
            <small>${escapeHtml(i.hint)}</small>
          </button>`
          )
          .join("")
      : `<div style="padding:14px;color:var(--text-muted);text-align:center">Nenhum resultado encontrado.</div>`;
  }

  function openCmdk() {
    $("cmdk-modal")?.classList.remove("hidden");
    const inp = $("cmdk-input");
    if (inp) {
      inp.value = "";
      renderCmdkList("");
      setTimeout(() => inp.focus(), 20);
    }
  }

  function closeCmdk() {
    $("cmdk-modal")?.classList.add("hidden");
  }

  async function downloadFullBackup() {
    try {
      const includeSecrets = Boolean($("full-export-secrets")?.checked);
      const bundle = await api(`/api/backup/export-full?include_secrets=${includeSecrets ? "true" : "false"}`);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fw-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast("Backup completo exportado com sucesso.", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function runWatchdogNow() {
    try {
      const res = await api("/api/system/watchdog/run", { method: "POST" });
      toast(
        res.actions?.length
          ? `Watchdog reiniciou ${res.actions.length} serviço(s).`
          : "Watchdog verificado: todos os serviços ativos estão saudáveis.",
        "success"
      );
      if (state.currentView === "system") await renderSystemView();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function bindV3Events() {
    applySavedTheme();

    $("btn-theme-toggle")?.addEventListener("click", toggleTheme);
    $("btn-cmdk")?.addEventListener("click", openCmdk);
    $("cmdk-modal")?.addEventListener("click", (e) => {
      if (e.target === $("cmdk-modal")) closeCmdk();
      const itemBtn = e.target.closest("[data-cmdk-idx]");
      if (itemBtn) {
        const idx = Number(itemBtn.dataset.cmdkIdx);
        const item = state.cmdkItems[idx];
        closeCmdk();
        item?.run();
      }
    });
    $("cmdk-input")?.addEventListener("input", (e) => renderCmdkList(e.target.value));
    $("cmdk-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeCmdk();
      else if (e.key === "Enter" && state.cmdkItems[state.cmdkActiveIdx]) {
        e.preventDefault();
        const item = state.cmdkItems[state.cmdkActiveIdx];
        closeCmdk();
        item?.run();
      }
    });
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if ($("cmdk-modal")?.classList.contains("hidden")) openCmdk();
        else closeCmdk();
      }
    });

    // Overview shortcut cards
    $("overview-health-strip")?.addEventListener("click", (e) => {
      const target = e.target.closest("[data-goto]");
      if (target) switchView(target.dataset.goto);
    });

    // PBR rules
    $("btn-pbr-add")?.addEventListener("click", () => {
      syncPbrFromDom();
      state.pbrRules.push({ id: `pbr_${Date.now()}`, name: "Nova Regra", source: "", target_wan: "WAN2", enabled: true });
      drawPbrRules();
    });
    $("pbr-rules-list")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pbr-del]");
      if (btn) {
        syncPbrFromDom();
        state.pbrRules.splice(Number(btn.dataset.pbrDel), 1);
        drawPbrRules();
      }
    });

    // IPS events
    $("ips-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const feeds = [...document.querySelectorAll('input[name="ips-feed"]:checked')].map((i) => i.value);
        const countries = [...document.querySelectorAll('input[name="ips-geoip-country"]:checked')].map((i) => i.value);
        const whitelist = ($("ips-whitelist").value || "").split(",").map((s) => s.trim()).filter(Boolean);
        const customUrls = ($("ips-custom-feeds").value || "").split("\n").map((s) => s.trim()).filter(Boolean);
        await api("/api/ips/settings", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("ips-enabled").checked,
            drop_invalid: $("ips-drop-invalid").checked,
            anti_scan_enabled: $("ips-anti-scan").checked,
            anti_syn_flood_enabled: $("ips-anti-syn").checked,
            auto_ban_login_failures: $("ips-autoban-login").checked,
            auto_ban_ttl_minutes: Number($("ips-autoban-ttl").value || 60),
            syn_rate_limit: $("ips-syn-limit").value.trim() || "60/sec",
            icmp_rate_limit: "15/sec",
            whitelist_cidrs: whitelist.length ? whitelist : ["127.0.0.1/32"],
            enabled_feeds: feeds,
            custom_feed_urls: customUrls,
            geoip_enabled: $("ips-geoip-enabled").checked,
            geoip_blocked_countries: countries,
          }),
        });
        toast("Configurações IPS salvas e aplicadas.", "success");
        await renderIpsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("btn-ips-refresh-feeds")?.addEventListener("click", async () => {
      const btn = $("btn-ips-refresh-feeds");
      btn.disabled = true;
      btn.textContent = "Atualizando...";
      try {
        const res = await api("/api/ips/feeds/refresh", { method: "POST" });
        const errs = res.errors?.length || 0;
        toast(errs ? `Feeds atualizados com ${errs} aviso(s).` : "Feeds & GeoIP atualizados!", errs ? "info" : "success");
        await renderIpsView();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Atualizar Feeds & GeoIP";
      }
    });
    $("ips-ban-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/ips/bans", {
          method: "POST",
          body: JSON.stringify({
            ip: $("ips-ban-ip").value.trim(),
            reason: $("ips-ban-reason").value.trim() || "Bloqueio manual via IPS",
            ttl_minutes: Number($("ips-ban-ttl").value || 60),
          }),
        });
        $("ips-ban-ip").value = "";
        $("ips-ban-reason").value = "";
        toast("IP adicionado à lista de bloqueio.", "success");
        await renderIpsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("ips-bans-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-ips-unban]");
      if (!btn) return;
      try {
        await api(`/api/ips/bans/${encodeURIComponent(btn.dataset.ipsUnban)}`, { method: "DELETE" });
        toast("IP desbanido.", "info");
        await renderIpsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // QoS events
    $("qos-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/qos/settings", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("qos-enabled").checked,
            wan_interface: $("qos-wan-if").value || null,
            lan_interface: $("qos-lan-if").value || null,
            total_download_mbps: Number($("qos-total-dl").value || 100),
            total_upload_mbps: Number($("qos-total-ul").value || 50),
            qdisc: $("qos-qdisc").value,
            voip_priority: $("qos-voip").checked,
            rules: state.qosData?.config?.rules || [],
          }),
        });
        const warnCount = res.warnings?.length || 0;
        toast(warnCount ? `QoS salvo (${warnCount} aviso(s) tc).` : "QoS salvo e aplicado.", warnCount ? "info" : "success");
        await renderQosView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("btn-qos-preset-voip")?.addEventListener("click", () => {
      $("qos-enabled").checked = true;
      $("qos-voip").checked = true;
      $("qos-qdisc").value = "cake";
      toast("Preset VoIP + Anti-Bufferbloat (CAKE) carregado — clique em 'Salvar & Aplicar QoS'.", "info");
    });
    $("qos-rule-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/qos/rules", {
          method: "POST",
          body: JSON.stringify({
            name: $("qos-r-name").value.trim(),
            target_cidr: $("qos-r-cidr").value.trim(),
            download_mbps: Number($("qos-r-dl").value || 15),
            upload_mbps: Number($("qos-r-ul").value || 5),
            priority: Number($("qos-r-prio").value || 3),
          }),
        });
        e.target.reset();
        toast("Regra QoS adicionada.", "success");
        await renderQosView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("qos-rules-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-qos-del]");
      if (!btn) return;
      try {
        await api(`/api/qos/rules/${encodeURIComponent(btn.dataset.qosDel)}`, { method: "DELETE" });
        toast("Regra QoS removida.", "info");
        await renderQosView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // VPN WireGuard events
    $("vpn-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const subnets = ($("vpn-lan-subnets").value || "").split(",").map((s) => s.trim()).filter(Boolean);
        await api("/api/vpn/settings", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("vpn-enabled").checked,
            endpoint_host: $("vpn-endpoint").value.trim() || null,
            listen_port: Number($("vpn-port").value || 51820),
            address_cidr: $("vpn-cidr").value.trim() || "10.8.0.1/24",
            dns_servers: $("vpn-dns").value.trim() || "1.1.1.1, 8.8.8.8",
            allowed_lan_subnets: subnets.length ? subnets : ["0.0.0.0/0"],
          }),
        });
        toast("Servidor WireGuard atualizado.", "success");
        await renderVpnView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("vpn-peer-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/vpn/peers", {
          method: "POST",
          body: JSON.stringify({
            name: $("vpn-peer-name").value.trim(),
            tunnel_ip: $("vpn-peer-ip").value.trim() || null,
            full_tunnel: $("vpn-peer-full").checked,
          }),
        });
        $("vpn-peer-name").value = "";
        $("vpn-peer-ip").value = "";
        toast("Peer WireGuard criado! Clique em 'QR / .conf' para importar.", "success");
        await renderVpnView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("vpn-peers-tbody")?.addEventListener("click", async (e) => {
      const qrBtn = e.target.closest("[data-vpn-qr]");
      if (qrBtn) {
        try {
          const bundle = await api(`/api/vpn/peers/${encodeURIComponent(qrBtn.dataset.vpnQr)}/config`);
          state.currentVpnConf = { name: bundle.name, text: bundle.config_text };
          $("modal-vpn-qr-title").textContent = `WireGuard — ${bundle.name} (${bundle.tunnel_ip})`;
          $("vpn-conf-text").value = bundle.config_text;
          const qrBox = $("vpn-qr-box");
          if (bundle.qr_svg) {
            qrBox.innerHTML = bundle.qr_svg;
            $("vpn-qr-hint").textContent = "Escaneie com o app WireGuard (iOS / Android).";
          } else {
            qrBox.textContent = "Instale 'qrencode' para exibir QR SVG.";
            $("vpn-qr-hint").textContent = "Use o botão 'Baixar .conf' ao lado.";
          }
          $("modal-vpn-qr").classList.remove("hidden");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const tgBtn = e.target.closest("[data-vpn-toggle]");
      if (tgBtn) {
        try {
          await api(`/api/vpn/peers/${encodeURIComponent(tgBtn.dataset.vpnToggle)}/toggle?enabled=${tgBtn.dataset.vpnNext}`, { method: "POST" });
          await renderVpnView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const delBtn = e.target.closest("[data-vpn-del]");
      if (delBtn) {
        if (!confirm("Remover este peer WireGuard?")) return;
        try {
          await api(`/api/vpn/peers/${encodeURIComponent(delBtn.dataset.vpnDel)}`, { method: "DELETE" });
          toast("Peer removido.", "info");
          await renderVpnView();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });
    $("btn-vpn-copy-conf")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.currentVpnConf.text || "");
        toast("Configuração .conf copiada.", "success");
      } catch {
        $("vpn-conf-text").select();
        document.execCommand("copy");
        toast("Configuração copiada.", "success");
      }
    });
    $("btn-vpn-download-conf")?.addEventListener("click", () => {
      const safeName = (state.currentVpnConf.name || "peer").toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
      const blob = new Blob([state.currentVpnConf.text || ""], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fw-wg-${safeName}.conf`;
      a.click();
      URL.revokeObjectURL(url);
    });

    // System, Alerts, Watchdog, Diagnostics & Password
    $("btn-sys-refresh")?.addEventListener("click", () => renderSystemView());
    $("btn-sys-watchdog-run")?.addEventListener("click", runWatchdogNow);
    document.querySelectorAll("[data-sys-hours]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-sys-hours]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.sysHours = Number(btn.dataset.sysHours || 1);
        renderSystemView();
      });
    });
    $("diag-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = $("btn-diag-run");
      btn.disabled = true;
      btn.textContent = "Executando...";
      $("diag-output").textContent = "Aguardando resposta…";
      try {
        const res = await api("/api/system/diag", {
          method: "POST",
          body: JSON.stringify({
            tool: $("diag-tool").value,
            target: $("diag-target").value.trim(),
            port: $("diag-port").value ? Number($("diag-port").value) : null,
          }),
        });
        $("diag-output").textContent = `[${res.ok ? "OK" : "FALHA"} · ${res.elapsed_ms}ms]\n${res.output}`;
      } catch (err) {
        $("diag-output").textContent = `Erro: ${err.message}`;
      } finally {
        btn.disabled = false;
        btn.textContent = "Executar Teste";
      }
    });
    $("pw-change-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/change-password", {
          method: "POST",
          body: JSON.stringify({
            current_password: $("pw-current").value,
            new_password: $("pw-new").value,
            new_username: $("pw-user").value.trim() || null,
          }),
        });
        e.target.reset();
        $("default-pw-banner")?.classList.add("hidden");
        toast(`Senha alterada com sucesso para '${res.username}'! Outras sessões foram revogadas.`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("alerts-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/system/alerts/settings", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("al-enabled").checked,
            watchdog_enabled: $("al-watchdog").checked,
            watchdog_interval_seconds: Number($("al-interval").value || 60),
            webhook_url: $("al-webhook").value.trim() || null,
            telegram_bot_token: $("al-tg-token").value.trim() || null,
            telegram_chat_id: $("al-tg-chat").value.trim() || null,
            smtp_host: $("al-smtp-host").value.trim() || null,
            smtp_user: $("al-smtp-user").value.trim() || null,
            smtp_to: $("al-smtp-to").value.trim() || null,
            cpu_threshold_pct: Number($("al-cpu").value || 90),
            ram_threshold_pct: Number($("al-ram").value || 90),
            conntrack_threshold_pct: Number($("al-ct").value || 85),
          }),
        });
        toast("Alertas e Watchdog salvos.", "success");
        await renderSystemView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("btn-alerts-test")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/system/alerts/test", { method: "POST" });
        toast(
          res.sent ? `Alerta de teste enviado via: ${res.channels.join(", ")}` : `Teste registrado (nenhum canal externo enviado).`,
          res.sent ? "success" : "info"
        );
        await renderSystemView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Full Appliance Backup
    $("btn-full-export")?.addEventListener("click", downloadFullBackup);
    $("input-full-import")?.addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const bundle = JSON.parse(text);
        const applyFw = Boolean($("full-import-apply-fw")?.checked);
        const res = await api("/api/backup/import-full", {
          method: "POST",
          body: JSON.stringify({ bundle, apply_firewall: applyFw, safe_mode: isSafeMode() }),
        });
        if (res.rollback) updateRollbackUI(res.rollback);
        toast(`Backup restaurado (${res.restored_files.length} módulos).`, "success");
        await renderBackupView();
      } catch (err) {
        toast(`Erro ao importar backup: ${err.message}`, "error");
      } finally {
        e.target.value = "";
      }
    });
  }

  // ============================================================
  // FW v4.0 — Control Center, Objects, Packet Capture & Revisions
  // ============================================================

  function ringSvgHtml(pct, color, centerMain, centerSub = "") {
    const r = 27;
    const c = 2 * Math.PI * r;
    const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
    const offset = c - (clamped / 100) * c;
    return `
      <div class="ring-wrap">
        <svg class="ring-svg" viewBox="0 0 66 66">
          <circle class="ring-track" cx="33" cy="33" r="${r}"></circle>
          <circle class="ring-progress" cx="33" cy="33" r="${r}" stroke="${color}" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"></circle>
        </svg>
        <div class="ring-center"><span>${escapeHtml(centerMain)}</span>${centerSub ? `<small>${escapeHtml(centerSub)}</small>` : ""}</div>
      </div>`;
  }

  function gaugeColor(pct, invert = false) {
    const n = Number(pct || 0);
    if (invert) return n >= 80 ? "var(--green)" : n >= 55 ? "var(--amber)" : "var(--red)";
    return n >= 85 ? "var(--red)" : n >= 65 ? "var(--amber)" : "var(--green)";
  }

  function renderControlCenterDashboard(data) {
    const health = data.health || {};
    const posture = data.posture || { score: 0, grade: "—", label: "—", checks: [] };
    const ips = data.ips || {};
    const idsEng = data.ids_engines || {};
    const ac = data.access || {};
    const vpn = data.vpn || {};
    const qos = data.qos || {};
    const zonesPorts = data.zones?.ports || [];
    const fo = data.zones?.failover || {};

    // 1. Top 5 Radial Ring Gauges
    const gaugesEl = $("cc-gauges-row");
    if (gaugesEl) {
      const cpu = Number(health.cpu_pct || 0);
      const ram = Number(health.memory?.pct || 0);
      const disk = Number(health.disk?.pct || 0);
      const ct = Number(health.conntrack?.pct || 0);
      const scColor = gaugeColor(posture.score, true);
      gaugesEl.innerHTML = `
        <div class="cc-gauge-card score-card" data-goto="system" title="Clique para ver o checklist de segurança">
          ${ringSvgHtml(posture.score, scColor, posture.score, `NOTA ${posture.grade}`)}
          <div class="cc-gauge-meta">
            <span class="cc-gauge-title">Postura de Segurança</span>
            <strong class="cc-gauge-value">${escapeHtml(posture.label)}</strong>
            <span class="cc-gauge-sub">${posture.passed_count || 0}/${posture.total_checks || 10} controles ativos</span>
          </div>
        </div>
        <div class="cc-gauge-card">
          ${ringSvgHtml(cpu, gaugeColor(cpu), `${Math.round(cpu)}%`)}
          <div class="cc-gauge-meta">
            <span class="cc-gauge-title">CPU</span>
            <strong class="cc-gauge-value">${cpu.toFixed(1)}%</strong>
            <span class="cc-gauge-sub">Load ${(health.load_avg || []).map((v) => Number(v).toFixed(2)).join("/")}</span>
          </div>
        </div>
        <div class="cc-gauge-card cyan-top">
          ${ringSvgHtml(ram, gaugeColor(ram), `${Math.round(ram)}%`)}
          <div class="cc-gauge-meta">
            <span class="cc-gauge-title">Memória RAM</span>
            <strong class="cc-gauge-value">${health.memory?.used_mb || 0} MB</strong>
            <span class="cc-gauge-sub">de ${health.memory?.total_mb || 0} MB</span>
          </div>
        </div>
        <div class="cc-gauge-card ok-top">
          ${ringSvgHtml(disk, gaugeColor(disk), `${Math.round(disk)}%`)}
          <div class="cc-gauge-meta">
            <span class="cc-gauge-title">Armazenamento</span>
            <strong class="cc-gauge-value">${health.disk?.used_gb || 0} GB</strong>
            <span class="cc-gauge-sub">de ${health.disk?.total_gb || 0} GB</span>
          </div>
        </div>
        <div class="cc-gauge-card ${ct >= 80 ? "crit-top" : ""}">
          ${ringSvgHtml(ct, gaugeColor(ct), `${Math.round(ct)}%`)}
          <div class="cc-gauge-meta">
            <span class="cc-gauge-title">Conntrack</span>
            <strong class="cc-gauge-value">${health.conntrack?.count || 0}</strong>
            <span class="cc-gauge-sub">max ${health.conntrack?.max || 0}</span>
          </div>
        </div>
      `;
    }

    // 2. Virtual 4-Port Appliance Faceplate
    const fpEl = $("cc-faceplate");
    if (fpEl) {
      const portsHtml = zonesPorts
        .map((p) => {
          const isUp = p.live_state === "UP";
          const ipTxt = (p.live_ipv4 && p.live_ipv4[0]) || p.address || (p.interface ? p.mode : "livre");
          return `
            <div class="rj45-port" data-goto="zones" title="Configurar ${escapeHtml(p.role)}">
              <div class="rj45-socket ${isUp ? "up" : ""}"><span class="rj45-led"></span></div>
              <div class="rj45-meta">
                <strong>${escapeHtml(p.role)} · ${escapeHtml(p.interface || "—")}</strong>
                <span>${escapeHtml(String(ipTxt).split("/")[0])}</span>
              </div>
            </div>`;
        })
        .join("");
      const nl = data.ngfw_layers || {};
      const ngfwOnCount = [
        Boolean(nl.wan_suricata?.enabled),
        Boolean(nl.lan_l7_dnsbl?.enabled),
        Boolean(nl.crowdsec?.enabled),
        Boolean(nl.zeek_siem?.zeek_enabled || nl.zeek_siem?.siem_enabled),
      ].filter(Boolean).length;
      fpEl.innerHTML = `
        <div class="faceplate-brand">
          <strong>FW APPLIANCE v8.0 · nftables</strong>
          <span>${escapeHtml(data.system?.hostname || "fw")} · Up ${escapeHtml(formatUptime(health.uptime_seconds))}</span>
        </div>
        <div class="faceplate-ports">${portsHtml}</div>
        <div class="faceplate-extras">
          <span class="fp-pill ${data.vlan_count ? "on" : ""}" data-goto="vlans">VLANs: ${data.vlan_count || 0}</span>
          <span class="fp-pill ${ips.enabled ? "on" : ""}" data-goto="ips">IPS: ${ips.enabled ? "ON" : "OFF"}</span>
          <span class="fp-pill ${idsEng.suricata_enabled ? "on" : ""}" data-goto="ids">Suricata: ${idsEng.suricata_enabled ? escapeHtml(String(idsEng.suricata_mode || "ids").toUpperCase()) : "OFF"}</span>
          <span class="fp-pill ${ngfwOnCount > 0 ? "on" : ""}" data-goto="ngfw">NGFW: ${ngfwOnCount}/4</span>
          <span class="fp-pill ${vpn.enabled ? "on" : ""}" data-goto="vpn">VPN: ${vpn.connected_peers || 0}/${vpn.total_peers || 0}</span>
          <span class="fp-pill ${qos.enabled ? "on" : ""}" data-goto="qos">QoS: ${qos.enabled ? "ON" : "OFF"}</span>
          <span class="fp-pill" data-goto="packages">Pacotes</span>
        </div>
      `;
    }

    // 3. Control Center 3-Column Matrix
    const matrixEl = $("cc-matrix");
    if (matrixEl) {
      const drops = ips.drops || {};
      const dSum = Math.max(1, Number(drops.total || 0));
      const seg = (val, cls) => (val > 0 ? `<div class="${cls}" style="width:${Math.max(4, (val / dSum) * 100)}%" title="${val}"></div>` : "");
      const svcs = health.services || [];
      const svcRows = [
        ...svcs.map((s) => `<div class="cc-stat-row"><span><span class="svc-dot ${escapeHtml(s.state)}"></span>${escapeHtml(s.label)}</span><strong>${escapeHtml(s.state.toUpperCase())}</strong></div>`),
        `<div class="cc-stat-row"><span><span class="svc-dot ${fo.enabled ? "active" : "inactive"}"></span>Dual-WAN (${escapeHtml(fo.mode || "failover")})</span><strong>${fo.enabled ? "ON" : "OFF"}</strong></div>`,
        `<div class="cc-stat-row"><span><span class="svc-dot ${qos.enabled ? "active" : "inactive"}"></span>QoS Traffic Shaping</span><strong>${qos.enabled ? `${qos.rules_count || 0} REGRAS` : "OFF"}</strong></div>`,
      ].join("");

      const topHosts = data.top_hosts || [];
      const maxBytes = Math.max(1, ...topHosts.map((h) => Number(h.traffic?.total_bytes || 0)));
      const topHtml = topHosts.length
        ? topHosts
            .map((h) => {
              const totalB = Number(h.traffic?.total_bytes || 0);
              const pct = Math.round((totalB / maxBytes) * 100);
              return `
                <div>
                  <div class="cc-stat-row"><span class="mono">${escapeHtml(h.hostname || h.ip)}</span><strong>${formatBytes(totalB)}</strong></div>
                  <div class="rule-hit-bar"><div class="rule-hit-fill" style="width:${pct}%"></div></div>
                </div>`;
            })
            .join("")
        : `<p class="panel-subtitle">Sem consumo registrado ainda.</p>`;

      const pendingChecks = (posture.checks || []).filter((c) => !c.passed).slice(0, 5);
      const postureHtml = pendingChecks.length
        ? pendingChecks
            .map(
              (c) => `
            <div class="posture-item fail">
              <span>${escapeHtml(c.title)} <small class="mono">(+${c.weight})</small></span>
              <button type="button" class="btn btn-secondary btn-xs" data-goto="${escapeHtml(c.fix_view)}">Corrigir →</button>
            </div>`
            )
            .join("")
        : `<div class="posture-item pass"><span>Todos os controles recomendados estão ativos!</span><strong class="badge badge-accept">NOTA A</strong></div>`;

      matrixEl.innerHTML = `
        <article class="cc-card">
          <div class="cc-card-header"><h3>Serviços &amp; Proteção</h3><button class="btn btn-ghost btn-xs" data-goto="system">Gerenciar</button></div>
          <div class="cc-stat-list">${svcRows}</div>
        </article>

        <article class="cc-card">
          <div class="cc-card-header"><h3>Firewall, IPS &amp; Suricata</h3><button class="btn btn-ghost btn-xs" data-goto="ids">Abrir Suricata</button></div>
          <div class="cc-stat-list">
            <div class="cc-stat-row"><span>eBPF / XDP (Borda)</span><strong style="cursor:pointer" data-goto="ngfw">${data.xdp?.active ? `${data.xdp.total_drops || 0} drops (${data.xdp.drop_pps || 0} pps)` : "INATIVO"}</strong></div>
            <div class="cc-stat-row"><span>SOAR Autônomo</span><strong style="cursor:pointer" data-goto="ngfw">${data.soar?.enabled ? `${data.soar.quarantined_count || 0} quarent. · ${data.soar.incidents_total || 0} inc.` : "INATIVO"}</strong></div>
            <div class="cc-stat-row"><span>DPI L7 (nDPI)</span><strong style="cursor:pointer" data-goto="ngfw">${data.ndpi?.enabled ? `${data.ndpi.policies_count || 0} pol. · ${data.ndpi.detected_count || 0} protos` : (data.ndpi?.installed ? "PRONTO" : "AUSENTE")}</strong></div>
            <div class="cc-stat-row"><span>IPs Banidos</span><strong>${ips.banned_count || 0}</strong></div>
            <div class="cc-stat-row"><span>Entradas em Feeds/GeoIP</span><strong>${ips.feed_entries || 0}</strong></div>
            <div class="cc-stat-row"><span>Alertas Suricata (SIEM)</span><strong style="cursor:pointer" data-goto="ids">${idsEng.alerts_total || 0} (${idsEng.alerts_critical || 0} crít.)</strong></div>
            <div class="cc-stat-row"><span>Pacotes Bloqueados</span><strong>${drops.total || 0}</strong></div>
            <div class="threat-bar">
              ${seg(drops.ban, "threat-seg-ban")}
              ${seg(drops.feed, "threat-seg-feed")}
              ${seg(drops.scan, "threat-seg-scan")}
              ${seg(drops.flood, "threat-seg-flood")}
              ${seg(drops.geoip, "threat-seg-geo")}
            </div>
            <div class="cc-stat-row"><span>Objetos &amp; Aliases</span><strong style="cursor:pointer" data-goto="objects">${data.objects_count || 0}</strong></div>
          </div>
        </article>

        <article class="cc-card">
          <div class="cc-card-header"><h3>Usuários, Portal &amp; Web</h3><button class="btn btn-ghost btn-xs" data-goto="proxy">Configurar</button></div>
          <div class="cc-stat-list">
            <div class="cc-stat-row"><span>Portal Cativo</span><strong>${ac.portal_enabled ? "ATIVO" : "INATIVO"}</strong></div>
            <div class="cc-stat-row"><span>Sessões Autenticadas</span><strong>${ac.active_sessions || 0}</strong></div>
            <div class="cc-stat-row"><span>MACs Autorizados</span><strong>${ac.allowed_macs || 0}</strong></div>
            <div class="cc-stat-row"><span>Inspeção Web / SNI</span><strong>${ac.proxy_enabled ? (ac.transparent_mode ? "TRANSPARENTE" : "EXPLÍCITO") : "OFF"}</strong></div>
            <div class="cc-stat-row"><span>Filtro DNS</span><strong>${ac.dns_filter_enabled ? "ATIVO" : "INATIVO"}</strong></div>
          </div>
        </article>

        <article class="cc-card">
          <div class="cc-card-header"><h3>VPN WireGuard</h3><button class="btn btn-ghost btn-xs" data-goto="vpn">Gerenciar Peers</button></div>
          <div class="cc-stat-list">
            <div class="cc-stat-row"><span>Servidor</span><strong>${vpn.enabled ? "ONLINE" : "INATIVO"}</strong></div>
            <div class="cc-stat-row"><span>Peers Conectados</span><strong>${vpn.connected_peers || 0} / ${vpn.total_peers || 0}</strong></div>
            <div class="cc-stat-row"><span>Volume Recebido (RX)</span><strong>${formatBytes(vpn.rx_bytes || 0)}</strong></div>
            <div class="cc-stat-row"><span>Volume Enviado (TX)</span><strong>${formatBytes(vpn.tx_bytes || 0)}</strong></div>
          </div>
        </article>

        <article class="cc-card">
          <div class="cc-card-header"><h3>Top 5 Hosts (Consumo)</h3><button class="btn btn-ghost btn-xs" data-goto="hosts">Ver Todos</button></div>
          <div class="cc-stat-list">${topHtml}</div>
        </article>

        <article class="cc-card">
          <div class="cc-card-header"><h3>Hardening Recomendado</h3><button class="btn btn-ghost btn-xs" data-goto="system">Auditoria</button></div>
          <div class="posture-list">${postureHtml}</div>
        </article>
      `;
    }
  }

  // --- View: Network Objects & Aliases ---

  async function renderObjectsView() {
    const data = await api("/api/objects");
    state.objectsList = data.objects || [];
    const c = data.counts || {};
    $("obj-kpi-total").textContent = String(data.total || 0);
    $("obj-kpi-host").textContent = String(c.host || 0);
    $("obj-kpi-net").textContent = String((c.subnet || 0) + (c.group || 0));
    $("obj-kpi-svc").textContent = String(c.service || 0);

    $("objects-tbody").innerHTML = state.objectsList.length
      ? state.objectsList
          .map(
            (o) => `
          <tr>
            <td><strong>${escapeHtml(o.name)}</strong>${o.builtin ? ` <span class="badge badge-neutral" style="font-size:9px">PADRÃO</span>` : ""}</td>
            <td><span class="obj-type-badge obj-${escapeHtml(o.obj_type)}">${escapeHtml(o.obj_type)}</span></td>
            <td class="mono">${escapeHtml(o.value)}</td>
            <td>${escapeHtml(o.description || "—")}</td>
            <td class="action-row">
              <button class="btn btn-secondary btn-xs" data-obj-use="${escapeHtml(o.id)}">Usar em Regra</button>
              ${o.builtin ? "" : `<button class="btn btn-danger btn-xs" data-obj-del="${escapeHtml(o.id)}">Excluir</button>`}
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Nenhum objeto cadastrado.</td></tr>`;
  }

  // --- View: Packet Capture (tcpdump) ---

  async function renderCaptureView() {
    if (!state.interfaces.length) {
      const ov = await api("/api/overview");
      populateInterfaceSelects(ov.interfaces);
    }
  }

  // --- Rolling Backup History ---

  async function renderBackupHistory() {
    const tbody = $("backup-history-tbody");
    if (!tbody) return;
    try {
      const data = await api("/api/backup/history");
      const list = data.history || [];
      tbody.innerHTML = list.length
        ? list
            .map(
              (b) => `
            <tr>
              <td class="mono">${escapeHtml(b.filename)}</td>
              <td class="mono">${escapeHtml(new Date(b.created_at).toLocaleString("pt-BR"))}</td>
              <td>${b.modules_count} módulos</td>
              <td class="mono">${formatBytes(b.size_bytes)}</td>
              <td class="action-row">
                <button class="btn btn-secondary btn-xs" data-rev-restore="${escapeHtml(b.filename)}">Restaurar</button>
                <button class="btn btn-ghost btn-xs" data-rev-dl="${escapeHtml(b.filename)}">Baixar</button>
                <button class="btn btn-danger btn-xs" data-rev-del="${escapeHtml(b.filename)}">Excluir</button>
              </td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Nenhuma revisão completa salva ainda.</td></tr>`;
    } catch {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Histórico indisponível.</td></tr>`;
    }
  }

  function bindV4Events() {
    // Collapsible navigation rail
    $("btn-rail-collapse")?.addEventListener("click", () => {
      document.body.classList.toggle("sidebar-collapsed");
      localStorage.setItem("fw_rail_collapsed", document.body.classList.contains("sidebar-collapsed") ? "1" : "0");
    });

    // Delegate [data-goto] inside Control Center dynamic widgets
    ["cc-gauges-row", "cc-faceplate", "cc-matrix"].forEach((id) => {
      $(id)?.addEventListener("click", (e) => {
        const el = e.target.closest("[data-goto]");
        if (el) switchView(el.dataset.goto);
      });
    });

    // Rules target filter chips & quick block button
    $("rules-target-pills")?.addEventListener("click", (e) => {
      const pill = e.target.closest("[data-rule-target-filter]");
      if (pill) {
        document.querySelectorAll("#rules-target-pills [data-rule-target-filter]").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.ruleTargetFilter = pill.dataset.ruleTargetFilter || "ALL";
        const cached = state.tableCache[state.currentTable];
        if (cached) drawChains(cached);
      }
    });
    $("btn-rules-quick-block")?.addEventListener("click", async () => {
      const ip = prompt("Digite o IP ou CIDR para bloquear imediatamente (DROP em INPUT/FORWARD via IPS):");
      if (!ip || !ip.trim()) return;
      try {
        await api("/api/ips/bans", {
          method: "POST",
          body: JSON.stringify({ ip: ip.trim(), reason: "Bloqueio rápido via Regras", ttl_minutes: 0 }),
        });
        toast(`IP '${ip.trim()}' bloqueado na lista IPS.`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Objects CRUD & quick rule prefill
    $("object-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/objects", {
          method: "POST",
          body: JSON.stringify({
            name: $("obj-name").value.trim(),
            obj_type: $("obj-type").value,
            value: $("obj-value").value.trim(),
            description: $("obj-desc").value.trim(),
          }),
        });
        e.target.reset();
        toast("Objeto de rede salvo!", "success");
        await renderObjectsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("objects-tbody")?.addEventListener("click", async (e) => {
      const useBtn = e.target.closest("[data-obj-use]");
      if (useBtn) {
        const obj = state.objectsList.find((x) => x.id === useBtn.dataset.objUse);
        if (!obj) return;
        switchView("rules");
        setTimeout(() => {
          $("btn-open-rule-modal")?.click();
          if (obj.obj_type === "host" || obj.obj_type === "subnet") {
            $("rule-src").value = obj.value;
          } else if (obj.obj_type === "service") {
            const [proto, ports] = obj.value.split(":");
            $("rule-proto").value = proto || "tcp";
            $("rule-proto").dispatchEvent(new Event("change"));
            $("rule-dport").value = ports || "";
          } else {
            $("rule-comment").value = `Obj: ${obj.name} (${obj.value.slice(0, 60)})`;
          }
          toast(`Objeto '${obj.name}' carregado na nova regra.`, "info");
        }, 180);
        return;
      }
      const delBtn = e.target.closest("[data-obj-del]");
      if (delBtn) {
        try {
          await api(`/api/objects/${encodeURIComponent(delBtn.dataset.objDel)}`, { method: "DELETE" });
          toast("Objeto removido.", "info");
          await renderObjectsView();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Packet Capture
    $("capture-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = $("btn-cap-start");
      btn.disabled = true;
      btn.textContent = "Capturando...";
      $("cap-meta").textContent = "Aguardando pacotes…";
      try {
        const res = await api("/api/diagnostics/capture", {
          method: "POST",
          body: JSON.stringify({
            interface: $("cap-iface").value || "any",
            protocol: $("cap-proto").value,
            host: $("cap-host").value.trim() || null,
            port: $("cap-port").value ? Number($("cap-port").value) : null,
            count: Number($("cap-count").value || 40),
            timeout_seconds: 8,
          }),
        });
        state.lastCaptureRaw = res.raw_output || "";
        $("btn-cap-download")?.classList.toggle("hidden", !state.lastCaptureRaw);
        if (!res.available) {
          $("cap-meta").textContent = "Indisponível";
          $("cap-summary").innerHTML = "";
          $("cap-tbody").innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--amber)">${escapeHtml(res.error || "tcpdump indisponível.")}</td></tr>`;
          return;
        }
        $("cap-meta").textContent = `${res.count} pacote(s) em ${res.interface}`;
        const protoChips = (res.protocol_summary || []).map((p) => `<span class="proto-tag proto-${escapeHtml(p.protocol)}">${escapeHtml(p.protocol)}: ${p.count}</span>`).join("");
        const talkerChips = (res.top_talkers || []).slice(0, 4).map((t) => `<span class="status-chip mono">${escapeHtml(t.ip)} (${t.packets})</span>`).join("");
        $("cap-summary").innerHTML = protoChips + talkerChips;

        const pkts = res.packets || [];
        $("cap-tbody").innerHTML = pkts.length
          ? pkts
              .map(
                (p) => `
              <tr>
                <td class="mono">${escapeHtml(p.timestamp)}</td>
                <td><span class="proto-tag proto-${escapeHtml(p.protocol)}">${escapeHtml(p.protocol)}</span></td>
                <td class="mono">${escapeHtml(p.src)}</td>
                <td class="mono">${escapeHtml(p.dst)}</td>
                <td class="mono">${p.length}B</td>
                <td class="mono" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(p.raw)}">${escapeHtml(p.info)}</td>
                <td>${p.src_ip ? `<button class="btn btn-danger btn-xs" data-cap-ban="${escapeHtml(p.src_ip)}">Banir</button>` : ""}</td>
              </tr>`
              )
              .join("")
          : `<tr><td colspan="7" style="text-align:center;color:var(--text-muted)">Nenhum pacote capturado dentro do tempo limite.</td></tr>`;
      } catch (err) {
        toast(err.message, "error");
        $("cap-meta").textContent = "Erro";
      } finally {
        btn.disabled = false;
        btn.textContent = "Iniciar Captura";
      }
    });
    $("cap-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-cap-ban]");
      if (!btn) return;
      const ip = btn.dataset.capBan;
      if (!confirm(`Banir o IP ${ip} no motor IPS?`)) return;
      try {
        await api("/api/ips/bans", { method: "POST", body: JSON.stringify({ ip, reason: "Banido via Captura de Pacotes", ttl_minutes: 60 }) });
        toast(`IP ${ip} banido no IPS.`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("btn-cap-download")?.addEventListener("click", () => {
      const blob = new Blob([state.lastCaptureRaw || ""], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fw-capture-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.txt`;
      a.click();
      URL.revokeObjectURL(url);
    });

    // Rolling Backup History
    $("backup-rev-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const label = $("backup-rev-label").value.trim() || "manual";
        await api(`/api/backup/history?label=${encodeURIComponent(label)}`, { method: "POST" });
        $("backup-rev-label").value = "";
        toast("Revisão completa salva!", "success");
        await renderBackupHistory();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("backup-history-tbody")?.addEventListener("click", async (e) => {
      const rst = e.target.closest("[data-rev-restore]");
      if (rst) {
        const name = rst.dataset.revRestore;
        if (!confirm(`Restaurar revisão '${name}'?`)) return;
        try {
          const applyFw = Boolean($("full-import-apply-fw")?.checked);
          const res = await api(`/api/backup/history/${encodeURIComponent(name)}/restore?apply_firewall=${applyFw}&safe_mode=${isSafeMode()}`, { method: "POST" });
          if (res.rollback) updateRollbackUI(res.rollback);
          toast(`Revisão restaurada (${res.restored_files.length} módulos).`, "success");
          await renderBackupView();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const dl = e.target.closest("[data-rev-dl]");
      if (dl) {
        try {
          const bundle = await api(`/api/backup/history/${encodeURIComponent(dl.dataset.revDl)}`);
          const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = dl.dataset.revDl;
          a.click();
          URL.revokeObjectURL(url);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const del = e.target.closest("[data-rev-del]");
      if (del) {
        if (!confirm(`Excluir revisão '${del.dataset.revDel}'?`)) return;
        try {
          await api(`/api/backup/history/${encodeURIComponent(del.dataset.revDel)}`, { method: "DELETE" });
          toast("Revisão excluída.", "info");
          await renderBackupHistory();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });
  }

  // --- FW v6.0: Dedicated Suricata IDS/IPS & EVE JSON SIEM ---

  function switchIdsTab(tab) {
    const valid = ["engine", "alerts", "events", "feeds", "rules", "diag"];
    state.idsTab = valid.includes(tab) ? tab : "engine";
    document.querySelectorAll("#ids-tabs [data-ids-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.idsTab === state.idsTab);
    });
    document.querySelectorAll("#view-ids .ids-pane").forEach((pane) => {
      pane.classList.toggle("hidden", pane.id !== `ids-pane-${state.idsTab}`);
    });
    if (state.idsTab === "alerts") {
      loadIdsAlerts().catch(() => {});
    } else if (state.idsTab === "events") {
      loadIdsEvents().catch(() => {});
    } else if (state.idsTab === "diag") {
      loadIdsStats().catch(() => {});
    }
    syncHostsPolling();
  }

  function renderTopBarList(containerId, items, labelKey, emptyText) {
    const el = $(containerId);
    if (!el) return;
    if (!items || !items.length) {
      el.innerHTML = `<span class="panel-subtitle">${escapeHtml(emptyText)}</span>`;
      return;
    }
    const maxC = Math.max(1, ...items.map((t) => Number(t.count || 0)));
    el.innerHTML = items
      .slice(0, 5)
      .map(
        (t) => `
      <div>
        <div class="cc-stat-row" style="font-size:11.5px">
          <span class="${labelKey !== "signature" ? "mono" : ""}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:210px">${escapeHtml(t[labelKey])}</span>
          <strong>${t.count}</strong>
        </div>
        <div class="rule-hit-bar"><div class="rule-hit-fill" style="width:${Math.round((Number(t.count || 0) / maxC) * 100)}%"></div></div>
      </div>`
      )
      .join("");
  }

  function renderIdsAlertsTable(data) {
    const alerts = data?.alerts || [];
    const sum = data?.summary || {};
    $("ids-kpi-alerts").textContent = String(sum.total || 0);
    $("ids-kpi-critical").textContent = `${sum.critical || 0} críticos · ${sum.blocked || 0} bloqueados`;

    renderTopBarList("ids-top-sigs", sum.top_signatures, "signature", "Sem assinaturas disparadas.");
    renderTopBarList("ids-top-attackers", sum.top_attackers, "ip", "Sem atacantes registrados.");
    renderTopBarList("ids-top-targets", sum.top_targets, "target", "Sem alvos registrados.");

    const tbody = $("ids-alerts-tbody");
    if (!tbody) return;
    const sevLabel = (s) => (s === 1 ? "Crítico" : s === 2 ? "Alto" : "Médio");
    tbody.innerHTML = alerts.length
      ? alerts
          .map((a) => {
            const ts = String(a.timestamp || "").replace("T", " ").slice(0, 19);
            const srcPort = a.src_port ? `:${a.src_port}` : "";
            const dstPort = a.dst_port ? `:${a.dst_port}` : "";
            const extraMeta = [a.category, a.detail, a.ja3 ? `JA3 ${a.ja3.slice(0, 10)}…` : ""].filter(Boolean).join(" · ");
            return `
          <tr>
            <td class="mono" style="white-space:nowrap">${escapeHtml(ts || "—")}</td>
            <td><span class="sev-badge sev-${Number(a.severity) || 3}">${sevLabel(Number(a.severity))}</span></td>
            <td>
              <strong style="font-size:12.5px">${escapeHtml(a.signature)}</strong>
              <div class="panel-subtitle mono">SID ${a.sid}${extraMeta ? ` · ${escapeHtml(extraMeta)}` : ""}</div>
            </td>
            <td class="mono" style="font-size:11.5px">${escapeHtml(a.src_ip)}${srcPort} → ${escapeHtml(a.dst_ip)}${dstPort}</td>
            <td>
              <span class="proto-tag">${escapeHtml(a.proto)}</span>
              <span class="badge ${String(a.action).includes("block") || String(a.action).includes("drop") ? "badge-drop" : "badge-neutral"}" style="font-size:10px">${escapeHtml(a.action)}</span>
            </td>
            <td class="action-row">
              ${a.src_ip ? `<button type="button" class="btn btn-danger btn-xs" data-ids-ban="${escapeHtml(a.src_ip)}" data-ids-reason="${escapeHtml(`Suricata SID ${a.sid}: ${a.signature}`)}">Banir IP</button>` : ""}
              ${a.sid ? `<button type="button" class="btn btn-ghost btn-xs" data-ids-suppress="${a.sid}">Silenciar</button>` : ""}
            </td>
          </tr>`;
          })
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:18px">Nenhum alerta encontrado no <code>eve.json</code> para os filtros atuais.</td></tr>`;
  }

  function alertFilterParams() {
    const severity = Number($("ids-filter-sev")?.value || 0);
    const action = $("ids-filter-action")?.value || "all";
    const search = ($("ids-filter-search")?.value || "").trim();
    return `severity=${severity}&action=${encodeURIComponent(action)}&search=${encodeURIComponent(search)}`;
  }

  async function loadIdsAlerts() {
    const data = await api(`/api/ids/alerts?limit=150&${alertFilterParams()}`);
    renderIdsAlertsTable(data);
  }

  async function loadIdsEvents() {
    const evType = $("ids-ev-type")?.value || "all";
    const search = ($("ids-ev-search")?.value || "").trim();
    const data = await api(`/api/ids/events?event_type=${encodeURIComponent(evType)}&limit=120&search=${encodeURIComponent(search)}`);
    const events = data.events || [];
    const tbody = $("ids-events-tbody");
    if (!tbody) return;
    tbody.innerHTML = events.length
      ? events
          .map((e) => {
            const ts = String(e.timestamp || "").replace("T", " ").slice(0, 19);
            const dst = e.dst_port ? `${e.dst_ip}:${e.dst_port}` : e.dst_ip;
            return `
          <tr>
            <td class="mono" style="white-space:nowrap">${escapeHtml(ts || "—")}</td>
            <td><span class="suri-ev-pill suri-ev-${escapeHtml(e.event_type)}">${escapeHtml(e.event_type)}</span></td>
            <td class="mono" style="font-size:11.5px">${escapeHtml(e.src_ip)} → ${escapeHtml(dst)}</td>
            <td class="mono" style="font-size:11.5px;word-break:break-all">${escapeHtml(e.detail)}</td>
            <td style="font-size:11.5px">${escapeHtml(e.extra)}</td>
          </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px">Nenhum evento DNS/HTTP/TLS registrado em <code>eve.json</code> ainda.</td></tr>`;
  }

  function renderIdsStatsCards(stats, offloads) {
    const stEl = $("ids-stats-grid");
    if (stEl) {
      const s = stats || {};
      stEl.innerHTML = `
        <article class="metric-card">
          <span class="metric-label">Pacotes Capturados</span>
          <strong class="metric-value mono">${Number(s.kernel_packets || 0).toLocaleString("pt-BR")}</strong>
          <span class="metric-sub">${s.available ? `Uptime: ${formatUptime(s.uptime_seconds || 0)}` : "Aguardando stats EVE"}</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">Drops no Kernel</span>
          <strong class="metric-value mono">${Number(s.kernel_drops || 0).toLocaleString("pt-BR")}</strong>
          <span class="metric-sub">Taxa: ${Number(s.drop_pct || 0).toFixed(2)}%</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">Memória Flow</span>
          <strong class="metric-value mono">${Number(s.flow_memuse_mb || 0).toFixed(1)} MB</strong>
          <span class="metric-sub">Decodificado: ${formatBytes(s.decoder_bytes || 0)}</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">Alertas Detectados</span>
          <strong class="metric-value mono">${Number(s.detect_alerts || 0).toLocaleString("pt-BR")}</strong>
          <span class="metric-sub">Acumulado do motor</span>
        </article>
      `;
    }

    const offEl = $("ids-offloads-grid");
    if (offEl) {
      const entries = Object.entries(offloads || {});
      offEl.innerHTML = entries.length
        ? entries
            .map(([ifc, flags]) => {
              const pills = Object.entries(flags)
                .map(([k, v]) => `<span class="ids-meta-chip ${v === "off" ? "ok" : "warn"} mono">${escapeHtml(k)}: ${escapeHtml(v)}</span>`)
                .join("");
              return `
            <div class="suri-stat-box">
              <h4>Interface ${escapeHtml(ifc)} (ethtool)</h4>
              <div class="ids-engine-meta">${pills || '<span class="panel-subtitle">Sem dados.</span>'}</div>
            </div>`;
            })
            .join("")
        : `<p class="panel-subtitle">Instale <code>ethtool</code> em <strong>Pacotes &amp; Módulos</strong> para inspecionar GRO/LRO/TSO nas placas monitoradas.</p>`;
    }
  }

  async function loadIdsStats() {
    const data = await api("/api/ids/stats");
    renderIdsStatsCards(data.stats, data.nic_offloads);
  }

  function syncModeCards(mode) {
    const m = mode === "ips" ? "ips" : "ids";
    if ($("ids-suri-mode")) $("ids-suri-mode").value = m;
    $("suri-mode-card-ids")?.classList.toggle("active", m === "ids");
    $("suri-mode-card-ips")?.classList.toggle("active", m === "ips");
  }

  function fillIdsUi(data) {
    state.idsData = data;
    const cfg = data.config || {};
    const bins = data.binaries || {};
    const sum = data.alerts_summary || {};
    const st = data.stats || {};
    const builtins = data.builtin_signatures || [];
    const suppressed = new Set((cfg.suppressed_sids || []).map((x) => Number(x)));
    const enabledBuiltins = new Set((cfg.enabled_builtin_sids || []).map((x) => Number(x)));

    // Top 4 KPIs
    const suriState = cfg.suricata_enabled ? String(cfg.suricata_mode || "ids").toUpperCase() : "OFF";
    $("ids-kpi-suri").textContent = suriState;
    $("ids-kpi-suri-sub").textContent = bins.suricata_installed
      ? `${bins.suricata_version || "Instalado"} (${bins.suricata_service_state})`
      : bins.has_sse42 === false
      ? "CPU sem SSE4.2"
      : "Não instalado (Pacotes →)";

    $("ids-kpi-profile").textContent = cfg.suricata_profile || "balanced";
    $("ids-kpi-drops").textContent = st.available ? `Drops kernel: ${Number(st.drop_pct || 0).toFixed(2)}%` : "Sem stats EVE ainda";

    $("ids-kpi-alerts").textContent = String(sum.total || 0);
    $("ids-kpi-critical").textContent = `${sum.critical || 0} críticos · ${sum.blocked || 0} bloqueados`;

    const activeRules = enabledBuiltins.size + (cfg.custom_rules || []).length;
    $("ids-kpi-rules").textContent = String(activeRules);
    $("ids-kpi-suppressed").textContent = `${(cfg.suppressed_sids || []).length} silenciadas`;

    // Hero card & SSE4.2 banner
    const hero = $("ids-hero-card");
    const heroBadge = $("ids-hero-badge");
    hero?.classList.toggle("active", Boolean(cfg.suricata_enabled && bins.suricata_installed));
    hero?.classList.toggle("warn", Boolean(bins.has_sse42 === false && !bins.suricata_installed));
    if (heroBadge) {
      heroBadge.className = `badge ${cfg.suricata_enabled ? "badge-accept" : "badge-neutral"}`;
      heroBadge.textContent = cfg.suricata_enabled ? `ATIVO · ${suriState}` : "INATIVO";
    }
    $("ids-sse42-warn")?.classList.toggle("hidden", !(bins.has_sse42 === false && !bins.suricata_installed));

    const chip = (txt, cls) => `<span class="ids-meta-chip ${cls}">${escapeHtml(txt)}</span>`;
    $("ids-suri-chips").innerHTML = [
      chip(bins.suricata_installed ? "Binário instalado" : "Binário ausente", bins.suricata_installed ? "ok" : "warn"),
      chip(`Serviço: ${bins.suricata_service_state || "unavailable"}`, bins.suricata_service_state === "active" ? "ok" : "off"),
      chip(bins.suricata_update_installed ? "suricata-update OK" : "suricata-update ausente", bins.suricata_update_installed ? "ok" : "off"),
      chip(bins.has_sse42 === false ? "Sem SSE4.2" : "SSE4.2 OK", bins.has_sse42 === false ? "warn" : "ok"),
      chip(`Ifaces: ${(data.monitored_interfaces || []).join(", ") || "—"}`, "off"),
    ].join("");

    // Engine Form fields
    $("ids-suri-enabled").checked = Boolean(cfg.suricata_enabled);
    syncModeCards(cfg.suricata_mode || "ids");
    $("ids-suri-profile").value = cfg.suricata_profile || "balanced";
    $("ids-suri-nfq").value = String(cfg.suricata_nfq_num ?? 0);
    $("ids-suri-bypass").checked = cfg.suricata_nfq_bypass !== false;
    $("ids-suri-ifaces").value = (cfg.suricata_interfaces || []).join(", ");

    $("ids-home-net").value = cfg.home_net || "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
    $("ids-autoban-enabled").checked = Boolean(cfg.auto_block_enabled);
    $("ids-autoban-sev").value = String(cfg.auto_block_min_severity ?? 1);
    $("ids-autoban-ttl").value = String(cfg.auto_block_ttl_minutes ?? 120);
    $("ids-eve-http").checked = cfg.eve_log_http !== false;
    $("ids-eve-dns").checked = cfg.eve_log_dns !== false;
    $("ids-eve-tls").checked = cfg.eve_log_tls !== false;
    $("ids-eve-stats").checked = cfg.eve_log_stats !== false;

    // Feeds & Sources
    const activeSources = new Set(cfg.suricata_sources || []);
    $("ids-sources-grid").innerHTML = (data.available_sources || [])
      .map(
        (s) => `
      <label class="ids-source-item">
        <input type="checkbox" class="ids-src-chk" value="${escapeHtml(s.id)}" ${activeSources.has(s.id) ? "checked" : ""} />
        <div>
          <strong style="font-size:12.5px">${escapeHtml(s.label)}</strong>
          <div class="panel-subtitle mono" style="font-size:10.5px">${escapeHtml(s.id)}</div>
          <div class="panel-subtitle">${escapeHtml(s.description)}</div>
        </div>
      </label>`
      )
      .join("");
    $("ids-suri-last-upd").textContent = `Última sincronização: ${cfg.suricata_last_update ? new Date(cfg.suricata_last_update).toLocaleString("pt-BR") : "nunca"}`;

    // Suppressed SIDs
    const supList = cfg.suppressed_sids || [];
    $("ids-suppressed-list").innerHTML = supList.length
      ? supList
          .map(
            (sid) => `<span class="ids-meta-chip warn mono">SID ${sid} <button type="button" class="btn btn-ghost btn-xs" style="padding:0 4px" data-ids-unsuppress="${sid}">×</button></span>`
          )
          .join("")
      : `<span class="panel-subtitle">Nenhum SID silenciado.</span>`;

    // Built-in signatures table
    $("ids-builtins-tbody").innerHTML = builtins
      .map(
        (b) => `
      <tr>
        <td><input type="checkbox" class="ids-builtin-chk" value="${b.sid}" ${enabledBuiltins.has(Number(b.sid)) ? "checked" : ""} /></td>
        <td class="mono">${b.sid}${suppressed.has(Number(b.sid)) ? ' <span class="badge badge-neutral" style="font-size:9px">SILENCIADA</span>' : ""}</td>
        <td><span class="sev-badge sev-${b.severity}">${b.severity === 1 ? "Crítico" : b.severity === 2 ? "Alto" : "Médio"}</span></td>
        <td><span class="badge badge-neutral">${escapeHtml(b.category)}</span></td>
        <td>
          <strong>${escapeHtml(b.name)}</strong>
          <div class="panel-subtitle">${escapeHtml(b.description)}</div>
        </td>
      </tr>`
      )
      .join("");

    // Rule templates
    $("ids-rule-templates").innerHTML = (data.rule_templates || [])
      .map((t) => `<button type="button" class="btn btn-secondary btn-xs" data-ids-tpl="${escapeHtml(t.rule)}">${escapeHtml(t.label)}</button>`)
      .join("");

    // Custom rules table
    const cr = cfg.custom_rules || [];
    $("ids-custom-rules-tbody").innerHTML = cr.length
      ? cr
          .map(
            (r) => `
        <tr>
          <td class="mono">${r.sid}</td>
          <td><span class="badge ${r.action === "drop" || r.action === "reject" ? "badge-drop" : r.action === "pass" ? "badge-accept" : "badge-neutral"}">${escapeHtml(String(r.action || "alert").toUpperCase())}</span></td>
          <td>${escapeHtml(r.msg || "—")}</td>
          <td class="mono" style="font-size:11px;word-break:break-all">${escapeHtml(r.rule)}</td>
          <td><button type="button" class="btn btn-danger btn-xs" data-ids-del-rule="${r.sid}">Remover</button></td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:16px">Nenhuma regra customizada adicionada.</td></tr>`;

    // Config previews
    const prev = data.previews || {};
    $("ids-prev-suri").textContent = prev.suricata_yaml || "";
    $("ids-prev-rules").textContent = prev.custom_rules || "";
    renderIdsStatsCards(st, {});
  }

  function collectIdsSettingsPayload() {
    const ifaces = $("ids-suri-ifaces")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const sources = [...document.querySelectorAll(".ids-src-chk:checked")].map((el) => el.value);
    const builtins = [...document.querySelectorAll(".ids-builtin-chk:checked")].map((el) => Number(el.value));
    return {
      suricata_enabled: $("ids-suri-enabled").checked,
      suricata_mode: $("ids-suri-mode").value,
      suricata_profile: $("ids-suri-profile").value,
      suricata_interfaces: ifaces,
      suricata_nfq_num: Number($("ids-suri-nfq").value || 0),
      suricata_nfq_bypass: $("ids-suri-bypass").checked,
      suricata_sources: sources.length ? sources : ["et/open"],
      eve_log_http: $("ids-eve-http").checked,
      eve_log_dns: $("ids-eve-dns").checked,
      eve_log_tls: $("ids-eve-tls").checked,
      eve_log_stats: $("ids-eve-stats").checked,
      home_net: $("ids-home-net").value.trim(),
      auto_block_enabled: $("ids-autoban-enabled").checked,
      auto_block_min_severity: Number($("ids-autoban-sev").value || 1),
      auto_block_ttl_minutes: Number($("ids-autoban-ttl").value || 120),
      enabled_builtin_sids: builtins,
    };
  }

  async function renderIdsView() {
    const data = await api("/api/ids");
    fillIdsUi(data);
    switchIdsTab(state.idsTab || "engine");
  }

  async function runSuricataHotReload() {
    try {
      const res = await api("/api/ids/reload", { method: "POST" });
      toast(res.output || (res.ok ? "Suricata recarregado!" : "Falha no reload."), res.ok ? "success" : "warning");
    } catch (err) {
      toast(err.message || "Falha ao recarregar Suricata.", "error");
    }
  }

  async function runIdsTest() {
    const outEl = $("ids-test-output");
    if (outEl) outEl.innerHTML = `<div class="ids-engine-card"><strong>Validando suricata-fw.yaml…</strong></div>`;
    try {
      const res = await api("/api/ids/test", { method: "POST" });
      const item = res.suricata || {};
      if (outEl) {
        outEl.innerHTML = `
          <article class="ids-engine-card ${item.ok ? "active-card" : ""}">
            <div class="ids-engine-head">
              <h3>Resultado <code>suricata -T</code> <span class="badge ${item.ok ? "badge-accept" : "badge-drop"}">${item.ok ? "OK" : "AVISO"}</span></h3>
            </div>
            <pre class="ids-code-preview" style="min-height:90px">${escapeHtml(item.output || "Sem saída.")}</pre>
          </article>`;
      }
      toast(item.ok ? "Configuração Suricata validada com sucesso!" : "Validação Suricata concluída com avisos.", item.ok ? "success" : "info");
    } catch (err) {
      toast(err.message || "Falha ao validar Suricata.", "error");
    }
  }

  async function downloadAlertsExport(fmt) {
    try {
      const resp = await fetch(`/api/ids/alerts/export?fmt=${fmt}&${alertFilterParams()}`, {
        credentials: "same-origin",
        headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `suricata-alerts.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      toast(`Exportado suricata-alerts.${fmt}`, "success");
    } catch (err) {
      toast(err.message || "Falha ao exportar alertas.", "error");
    }
  }

  function bindV5Events() {
    $("ids-tabs")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-ids-tab]");
      if (btn) switchIdsTab(btn.dataset.idsTab);
    });
    $("btn-ids-refresh")?.addEventListener("click", () => renderIdsView().catch((err) => toast(err.message, "error")));
    $("btn-ids-hot-reload")?.addEventListener("click", runSuricataHotReload);
    $("btn-ids-quick-test")?.addEventListener("click", () => {
      switchIdsTab("diag");
      runIdsTest();
    });
    $("btn-ids-run-test")?.addEventListener("click", runIdsTest);
    $("btn-ids-refresh-stats")?.addEventListener("click", () => loadIdsStats().catch((err) => toast(err.message, "error")));
    $("btn-ids-goto-packages")?.addEventListener("click", () => switchView("packages"));

    ["suri-mode-card-ids", "suri-mode-card-ips"].forEach((id) => {
      $(id)?.addEventListener("click", (e) => syncModeCards(e.currentTarget.dataset.suriMode));
    });

    const saveSettings = async () => {
      try {
        const res = await api("/api/ids/settings", {
          method: "PUT",
          body: JSON.stringify(collectIdsSettingsPayload()),
        });
        fillIdsUi(res.status);
        const notes = (res.notes || []).join(" · ");
        if ($("ids-apply-notes")) $("ids-apply-notes").textContent = notes ? `Status: ${notes}` : "";
        toast(notes || "Configurações Suricata salvas!", "success");
      } catch (err) {
        toast(err.message || "Erro ao salvar Suricata.", "error");
      }
    };

    $("ids-settings-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      saveSettings();
    });
    $("btn-ids-save-builtins")?.addEventListener("click", saveSettings);
    $("btn-ids-builtins-all")?.addEventListener("click", () => {
      document.querySelectorAll(".ids-builtin-chk").forEach((c) => { c.checked = true; });
    });
    $("btn-ids-builtins-none")?.addEventListener("click", () => {
      document.querySelectorAll(".ids-builtin-chk").forEach((c) => { c.checked = false; });
    });

    $("ids-filter-sev")?.addEventListener("change", () => loadIdsAlerts().catch(() => {}));
    $("ids-filter-action")?.addEventListener("change", () => loadIdsAlerts().catch(() => {}));
    $("ids-filter-search")?.addEventListener("input", () => loadIdsAlerts().catch(() => {}));
    $("ids-alerts-live")?.addEventListener("change", syncHostsPolling);
    $("btn-ids-reload-alerts")?.addEventListener("click", () => loadIdsAlerts().catch((err) => toast(err.message, "error")));
    $("btn-ids-export-csv")?.addEventListener("click", () => downloadAlertsExport("csv"));
    $("btn-ids-export-json")?.addEventListener("click", () => downloadAlertsExport("json"));

    $("ids-ev-type")?.addEventListener("change", () => loadIdsEvents().catch(() => {}));
    $("ids-ev-search")?.addEventListener("input", () => loadIdsEvents().catch(() => {}));
    $("btn-ids-reload-events")?.addEventListener("click", () => loadIdsEvents().catch((err) => toast(err.message, "error")));

    $("btn-ids-update-suri")?.addEventListener("click", async () => {
      toast("Executando suricata-update…", "info");
      try {
        const res = await api("/api/ids/suricata/update", { method: "POST" });
        toast(res.ok ? "Feeds Suricata atualizados!" : res.output || "suricata-update indisponível neste host.", res.ok ? "success" : "warning");
        await renderIdsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("ids-rule-templates")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-ids-tpl]");
      if (btn) $("ids-rule-input").value = btn.dataset.idsTpl;
    });

    $("ids-rule-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/ids/rules", {
          method: "POST",
          body: JSON.stringify({ rule: $("ids-rule-input").value.trim() }),
        });
        $("ids-rule-input").value = "";
        fillIdsUi(res.status);
        toast(`Regra SID ${res.rule.sid} adicionada!`, "success");
      } catch (err) {
        toast(err.message || "Regra inválida.", "error");
      }
    });

    $("ids-custom-rules-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-ids-del-rule]");
      if (!btn) return;
      const sid = Number(btn.dataset.idsDelRule);
      if (!confirm(`Remover regra customizada SID ${sid}?`)) return;
      try {
        const res = await api(`/api/ids/rules/${sid}`, { method: "DELETE" });
        fillIdsUi(res.status);
        toast(`Regra SID ${sid} removida.`, "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("ids-alerts-tbody")?.addEventListener("click", async (e) => {
      const ban = e.target.closest("[data-ids-ban]");
      if (ban) {
        const ip = ban.dataset.idsBan;
        try {
          await api("/api/ips/bans", {
            method: "POST",
            body: JSON.stringify({ ip, reason: ban.dataset.idsReason || "Suricata Alert", ttl_minutes: 120 }),
          });
          toast(`IP ${ip} banido via IPS!`, "success");
        } catch (err) {
          toast(err.message || "Falha ao banir IP.", "error");
        }
        return;
      }
      const sup = e.target.closest("[data-ids-suppress]");
      if (sup) {
        const sid = Number(sup.dataset.idsSuppress);
        try {
          await api(`/api/ids/suppress/${sid}`, { method: "POST" });
          toast(`SID ${sid} silenciado.`, "info");
          await renderIdsView();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    $("ids-suppressed-list")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-ids-unsuppress]");
      if (!btn) return;
      const sid = Number(btn.dataset.idsUnsuppress);
      try {
        await api(`/api/ids/suppress/${sid}`, { method: "DELETE" });
        toast(`SID ${sid} reativado.`, "success");
        await renderIdsView();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  // --- FW v5.1: Firewall Packages & Modules Manager ---

  function pkgStateLabel(st) {
    if (st === "installed") return "Instalado";
    if (st === "broken") return "Quebrado / Parcial";
    if (st === "incompatible_cpu") return "Requer SSE4.2";
    if (st === "unavailable_repo") return "Fora do apt";
    return "Não instalado";
  }

  function renderPkgJob(job) {
    const panel = $("pkg-job-panel");
    if (!panel) return;
    if (!job || (!job.running && (!job.logs || !job.logs.length) && job.exit_code === null)) {
      panel.classList.add("hidden");
      return;
    }
    panel.classList.remove("hidden");
    const actionMap = {
      install: "Instalação de Pacote",
      remove: "Remoção de Pacote",
      install_missing: "Instalação em Lote",
      update_index: "Atualização de Índices (apt-get update)",
      repair: "Reparo dpkg / apt",
    };
    $("pkg-job-title").textContent = `${actionMap[job.action] || "Operação"}${job.targets?.length ? ` · ${job.targets.slice(0, 4).join(", ")}${job.targets.length > 4 ? "…" : ""}` : ""}`;
    $("pkg-job-msg").textContent = job.message || "—";

    const badge = $("pkg-job-badge");
    const bar = $("pkg-job-bar");
    bar.style.width = `${Math.max(0, Math.min(100, Number(job.progress_pct || 0)))}%`;
    bar.classList.remove("warn", "err");

    if (job.running) {
      badge.className = "badge badge-neutral";
      badge.textContent = `Executando (${job.progress_pct || 0}%)`;
    } else if (job.exit_code === 0) {
      badge.className = "badge badge-accept";
      badge.textContent = "Concluído";
    } else {
      badge.className = "badge badge-drop";
      badge.textContent = `Erro (${job.exit_code})`;
      bar.classList.add("err");
    }

    const consoleEl = $("pkg-job-logs");
    consoleEl.textContent = (job.logs || []).join("\n") || "Aguardando saída do comando…";
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function startPkgJobPolling() {
    if (state.pkgJobTimer) {
      clearInterval(state.pkgJobTimer);
      state.pkgJobTimer = null;
    }
    state.pkgJobTimer = setInterval(async () => {
      if (!state.authenticated || state.currentView !== "packages") {
        clearInterval(state.pkgJobTimer);
        state.pkgJobTimer = null;
        return;
      }
      try {
        const job = await api("/api/packages/job");
        renderPkgJob(job);
        if (!job.running) {
          clearInterval(state.pkgJobTimer);
          state.pkgJobTimer = null;
          toast(job.exit_code === 0 ? "Operação de pacotes concluída!" : `Operação finalizada com código ${job.exit_code}.`, job.exit_code === 0 ? "success" : "warning");
          await renderPackagesView(false);
        }
      } catch {
        clearInterval(state.pkgJobTimer);
        state.pkgJobTimer = null;
      }
    }, 1500);
  }

  function renderPackagesTable() {
    const data = state.packagesData;
    const tbody = $("pkg-tbody");
    if (!data || !tbody) return;
    const q = (state.pkgSearch || "").trim().toLowerCase();
    const jobRunning = Boolean(data.job?.running);

    const filtered = (data.packages || []).filter((p) => {
      if (state.pkgCategory === "PENDING") {
        if (p.state === "installed") return false;
      } else if (state.pkgCategory !== "ALL" && p.category !== state.pkgCategory) {
        return false;
      }
      if (q) {
        const hay = `${p.name} ${p.label} ${p.category} ${p.description} ${p.note || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    tbody.innerHTML = filtered.length
      ? filtered
          .map((p) => {
            const essTag = p.essential ? ' <span class="badge badge-neutral" style="font-size:9px">ESSENCIAL</span>' : "";
            const noteHtml = p.note ? `<div class="pkg-note">${escapeHtml(p.note)}</div>` : "";
            const aliasHtml =
              p.matched_package && p.matched_package !== p.name
                ? ` <span class="panel-subtitle mono" style="font-size:10px">(via ${escapeHtml(p.matched_package)})</span>`
                : "";
            const installBtn = p.state === "installed"
              ? ""
              : `<button type="button" class="btn btn-primary btn-xs" data-pkg-install="${escapeHtml(p.name)}" ${!p.can_install || jobRunning ? "disabled" : ""}>${p.state === "broken" ? "Reinstalar" : "Instalar"}</button>`;
            const removeBtn = p.can_remove
              ? `<button type="button" class="btn btn-danger btn-xs" data-pkg-remove="${escapeHtml(p.name)}" ${jobRunning ? "disabled" : ""}>Remover</button>`
              : p.essential && p.state === "installed"
              ? `<span class="panel-subtitle" style="font-size:10.5px">Protegido</span>`
              : "";
            return `
          <tr>
            <td>
              <strong>${escapeHtml(p.label)}</strong>${essTag}
              <div class="panel-subtitle mono" style="font-size:11px">${escapeHtml(p.name)}${aliasHtml}</div>
            </td>
            <td><span class="pkg-cat-badge">${escapeHtml(p.category)}</span></td>
            <td><span class="pkg-state ${escapeHtml(p.state)}">${escapeHtml(pkgStateLabel(p.state))}</span></td>
            <td class="mono" style="font-size:11px">${escapeHtml(p.version || "—")}</td>
            <td>
              <span style="font-size:12px">${escapeHtml(p.description)}</span>
              ${noteHtml}
            </td>
            <td class="action-row">${installBtn}${removeBtn || (installBtn ? "" : `<span class="panel-subtitle">—</span>`)}</td>
          </tr>`;
          })
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:18px">Nenhum pacote encontrado para este filtro.</td></tr>`;
  }

  async function renderPackagesView(refreshApt = false) {
    const data = await api(`/api/packages${refreshApt ? "?refresh=true" : ""}`);
    state.packagesData = data;
    const c = data.counts || {};

    $("pkg-kpi-pct").textContent = `${data.progress_pct || 0}%`;
    const kpiBar = $("pkg-kpi-bar");
    kpiBar.style.width = `${data.progress_pct || 0}%`;
    kpiBar.classList.toggle("warn", (data.progress_pct || 0) < 80 && !data.broken_count);
    kpiBar.classList.toggle("err", Boolean(data.broken_count));

    $("pkg-kpi-installed").textContent = `${c.installed || 0} / ${c.total || 0}`;
    $("pkg-kpi-essential").textContent = `Essenciais: ${c.essential_installed || 0} / ${c.essential || 0}`;

    $("pkg-kpi-missing").textContent = String(c.missing || 0);
    $("pkg-kpi-unavailable").textContent = `${(c.unavailable_repo || 0) + (c.incompatible || 0)} incompat./fora do apt`;

    $("pkg-kpi-health").textContent = data.broken_count ? `${data.broken_count} pend.` : data.apt_available ? "SAUDÁVEL" : "CONSULTA";
    $("pkg-kpi-cpu").textContent = `${data.arch || "—"} · ${data.has_sse42 ? "SSE4.2 OK" : "Sem SSE4.2"}`;

    $("pkg-apt-unavailable")?.classList.toggle("hidden", Boolean(data.apt_available));
    const brokenBanner = $("pkg-broken-banner");
    if (brokenBanner) {
      brokenBanner.classList.toggle("hidden", !data.broken_count);
      if (data.broken_count) {
        $("pkg-broken-list").textContent = ` ${(data.broken_packages || []).join(", ")}`;
      }
    }

    const disableBatch = !data.apt_available || Boolean(data.job?.running);
    const missingBtn = $("btn-pkg-install-missing");
    if (missingBtn) {
      missingBtn.disabled = disableBatch || !c.missing_compatible;
      missingBtn.textContent = !data.apt_available
        ? "Requer apt/dpkg"
        : c.missing_compatible
        ? `Instalar Faltantes (${c.missing_compatible})`
        : "Tudo Instalado";
    }
    if ($("btn-pkg-update-index")) $("btn-pkg-update-index").disabled = disableBatch;
    if ($("btn-pkg-repair")) $("btn-pkg-repair").disabled = disableBatch;

    // Category chips
    const chips = [
      { id: "ALL", label: `Todos (${c.total || 0})` },
      { id: "PENDING", label: `Pendentes (${(c.missing || 0) + (c.broken || 0) + (c.incompatible || 0) + (c.unavailable_repo || 0)})` },
      ...(data.categories || []).map((cat) => ({ id: cat, label: cat })),
    ];
    $("pkg-category-chips").innerHTML = chips
      .map(
        (ch) => `<button type="button" class="pkg-chip ${state.pkgCategory === ch.id ? "active" : ""}" data-pkg-cat="${escapeHtml(ch.id)}">${escapeHtml(ch.label)}</button>`
      )
      .join("");

    renderPackagesTable();
    renderPkgJob(data.job);
    if (data.job?.running) {
      startPkgJobPolling();
    }
  }

  function bindV51Events() {
    $("btn-pkg-refresh")?.addEventListener("click", () => renderPackagesView(true).catch((err) => toast(err.message, "error")));
    $("pkg-search-input")?.addEventListener("input", (e) => {
      state.pkgSearch = e.target.value || "";
      renderPackagesTable();
    });
    $("pkg-category-chips")?.addEventListener("click", (e) => {
      const chip = e.target.closest("[data-pkg-cat]");
      if (!chip) return;
      state.pkgCategory = chip.dataset.pkgCat || "ALL";
      document.querySelectorAll("#pkg-category-chips .pkg-chip").forEach((b) => b.classList.toggle("active", b === chip));
      renderPackagesTable();
    });

    const runPkgAction = async (url, confirmMsg) => {
      if (confirmMsg && !confirm(confirmMsg)) return;
      try {
        const job = await api(url, { method: "POST" });
        renderPkgJob(job);
        startPkgJobPolling();
        toast("Operação iniciada! Acompanhe o log acima.", "info");
      } catch (err) {
        toast(err.message || "Falha ao executar ação de pacotes.", "error");
      }
    };

    $("btn-pkg-update-index")?.addEventListener("click", () => runPkgAction("/api/packages/update-index"));
    $("btn-pkg-install-missing")?.addEventListener("click", () =>
      runPkgAction("/api/packages/install-missing", "Instalar todos os pacotes compatíveis pendentes do firewall?")
    );
    $("btn-pkg-repair")?.addEventListener("click", () =>
      runPkgAction("/api/packages/repair", "Executar reparo automático do dpkg/apt (remove pacotes incompatíveis sem SSE4.2 se existirem)?")
    );
    $("btn-pkg-repair-banner")?.addEventListener("click", () =>
      runPkgAction("/api/packages/repair", "Reparar os pacotes pendentes/quebrados no dpkg agora?")
    );

    $("pkg-tbody")?.addEventListener("click", (e) => {
      const inst = e.target.closest("[data-pkg-install]");
      if (inst) {
        const pkg = inst.dataset.pkgInstall;
        runPkgAction(`/api/packages/${encodeURIComponent(pkg)}/install`, `Instalar o pacote '${pkg}'?`);
        return;
      }
      const rem = e.target.closest("[data-pkg-remove]");
      if (rem) {
        const pkg = rem.dataset.pkgRemove;
        runPkgAction(`/api/packages/${encodeURIComponent(pkg)}/remove`, `Remover o pacote opcional '${pkg}'?`);
      }
    });
  }

  // --- FW v7.0: NGFW 4-Layer Architecture (App-ID L7, DNSBL, CrowdSec, Zeek, SIEM) ---

  function switchNgfwTab(tab) {
    state.ngfwTab = ["l7", "crowdsec", "zeek", "siem", "xdp", "soar", "ndpi", "ztna", "sslbump"].includes(tab) ? tab : "l7";
    document.querySelectorAll("#ngfw-tabs .ids-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.ngfwTab === state.ngfwTab);
    });
    ["l7", "crowdsec", "zeek", "siem", "xdp", "soar", "ndpi", "ztna", "sslbump"].forEach((t) => {
      const pane = $(`ngfw-pane-${t}`);
      if (pane) pane.classList.toggle("hidden", t !== state.ngfwTab);
    });
    if (state.ngfwTab === "zeek") loadZeekLogs();
    if (state.ngfwTab === "xdp") loadXdpStatus();
    if (state.ngfwTab === "soar") loadSoarStatus();
    if (state.ngfwTab === "ndpi") loadNdpiStatus();
    if (state.ngfwTab === "ztna" || state.ngfwTab === "sslbump") loadZtnaStatus();
  }

  function renderNgfwLayersBar(data) {
    const bar = $("ngfw-layers-bar");
    if (!bar || !data) return;
    const suri = data.wan_suricata || {};
    const l7 = data.lan_l7 || {};
    const l7Cfg = l7.config || {};
    const cs = data.crowdsec || {};
    const csCfg = cs.config || {};
    const csSys = cs.system || {};
    const zk = data.zeek_siem || {};
    const zkCfg = zk.config || {};
    const zkSys = zk.system || {};

    const cards = [
      {
        step: "Camada 1 · WAN",
        title: "Suricata IDS/IPS",
        desc: suri.enabled
          ? `Ativo (${String(suri.mode || "ids").toUpperCase()})`
          : suri.installed
          ? "Instalado · Inativo"
          : "Aguardando instalação",
        cls: suri.enabled ? "on" : suri.installed ? "partial" : "",
        badge: suri.enabled ? "badge-accept" : "badge-neutral",
        badgeText: suri.enabled ? "ON" : "OFF",
        action: () => switchView("ids"),
      },
      {
        step: "Camada 2 · LAN",
        title: "App-ID L7 & DNSBL",
        desc: l7Cfg.enabled
          ? `${l7.total_blocked_domains || 0} domínios bloqueados`
          : `${(l7Cfg.blocked_apps || []).length} apps selecionados`,
        cls: l7Cfg.enabled ? "on" : (l7Cfg.blocked_apps || []).length ? "partial" : "",
        badge: l7Cfg.enabled ? "badge-accept" : "badge-neutral",
        badgeText: l7Cfg.enabled ? "ON" : "OFF",
        action: () => switchNgfwTab("l7"),
      },
      {
        step: "Camada 3 · Reputação",
        title: "CrowdSec + Bouncer",
        desc: csSys.engine_state === "active"
          ? `${cs.decisions_count || 0} banimentos ativos`
          : csSys.cscli_installed
          ? "Instalado · Inativo"
          : "Script opcional pronto",
        cls: csSys.engine_state === "active" ? "on" : csSys.cscli_installed || csCfg.enabled ? "partial" : "",
        badge: csSys.engine_state === "active" ? "badge-accept" : "badge-neutral",
        badgeText: csSys.engine_state === "active" ? "ON" : "OFF",
        action: () => switchNgfwTab("crowdsec"),
      },
      {
        step: "Camada 4 · Forense",
        title: "Zeek + SIEM",
        desc: `${zkCfg.zeek_enabled && zkSys.zeek_installed ? "Zeek ON" : "Zeek OFF"} · ${zkCfg.siem_enabled ? String(zkCfg.siem_format || "gelf").toUpperCase() : "SIEM OFF"}`,
        cls: zkCfg.siem_enabled && zkCfg.zeek_enabled ? "on" : zkCfg.siem_enabled || zkCfg.zeek_enabled ? "partial" : "",
        badge: zkCfg.siem_enabled || zkCfg.zeek_enabled ? "badge-accept" : "badge-neutral",
        badgeText: zkCfg.siem_enabled || zkCfg.zeek_enabled ? "ON" : "OFF",
        action: () => switchNgfwTab(zkCfg.siem_enabled && !zkCfg.zeek_enabled ? "siem" : "zeek"),
      },
    ];

    bar.innerHTML = cards
      .map(
        (c, idx) => `
        <button type="button" class="ngfw-layer-card ${c.cls}" data-ngfw-layer="${idx}">
          <div class="ngfw-layer-step">
            <span>${escapeHtml(c.step)}</span>
            <span class="badge ${c.badge}">${escapeHtml(c.badgeText)}</span>
          </div>
          <strong>${escapeHtml(c.title)}</strong>
          <small style="color:var(--text-secondary)">${escapeHtml(c.desc)}</small>
        </button>`
      )
      .join("");

    bar.querySelectorAll("[data-ngfw-layer]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.ngfwLayer);
        cards[idx]?.action();
      });
    });
  }

  function fillNgfwL7(l7) {
    if (!l7) return;
    const cfg = l7.config || {};
    const apps = l7.apps || [];
    const feeds = l7.feeds || [];
    const brk = l7.breakdown || {};
    const za = l7.zenarmor || {};

    $("ngfw-l7-kpi-total").textContent = Number(l7.total_blocked_domains || 0).toLocaleString("pt-BR");
    $("ngfw-l7-kpi-state").textContent = cfg.enabled
      ? `Ativo · ${brk.apps || 0} apps / ${brk.custom || 0} custom`
      : "Motor DNSBL inativo";
    $("ngfw-l7-kpi-apps").textContent = `${(cfg.blocked_apps || []).length}/${apps.length || 12}`;
    $("ngfw-l7-kpi-feeds").textContent = `${(cfg.dnsbl_feeds || []).length}/${feeds.length || 5}`;
    const cachedSum = feeds.reduce((acc, f) => acc + Number(f.count || 0), 0);
    $("ngfw-l7-kpi-feed-domains").textContent = `${cachedSum.toLocaleString("pt-BR")} domínios em cache`;
    $("ngfw-l7-kpi-last").textContent = cfg.last_update
      ? new Date(cfg.last_update).toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })
      : "Nunca";
    $("ngfw-l7-kpi-dnsmasq").textContent = l7.dnsmasq_installed ? "dnsmasq instalado" : "dnsmasq ausente";

    const zaEl = $("ngfw-zenarmor-status");
    if (zaEl) {
      zaEl.innerHTML = za.installed
        ? ` <strong>Zenarmor detectado</strong> (<code>eastpect: ${escapeHtml(za.service_state)}</code>).`
        : " Zenarmor (proprietário/opcional) não detectado — camada nativa pronta para uso imediato.";
    }

    $("ngfw-l7-enabled").checked = Boolean(cfg.enabled);
    $("ngfw-l7-sinkhole").value = cfg.sinkhole_ip === "127.0.0.1" ? "127.0.0.1" : "0.0.0.0";
    $("ngfw-l7-custom").value = (cfg.custom_blocked_domains || []).join("\n");
    $("ngfw-l7-whitelist").value = (cfg.whitelist_domains || []).join("\n");
    $("ngfw-l7-preview").textContent = l7.preview_head || "# Nenhum domínio bloqueado no momento.";

    const appsGrid = $("ngfw-apps-grid");
    if (appsGrid) {
      appsGrid.innerHTML = apps
        .map(
          (a) => `
          <label class="ngfw-app-card ${a.blocked ? "blocked" : ""}" data-app-card="${escapeHtml(a.id)}">
            <div>
              <strong style="display:block;font-size:13px">${escapeHtml(a.name)}</strong>
              <small style="color:var(--text-secondary);display:block;margin-top:2px;line-height:1.35">${escapeHtml(a.description)}</small>
              <span class="mono" style="font-size:10.5px;color:var(--text-muted)">${a.domains_count || 0} domínios</span>
            </div>
            <input type="checkbox" name="ngfw-app" value="${escapeHtml(a.id)}" ${a.blocked ? "checked" : ""} />
          </label>`
        )
        .join("");
    }

    const feedsGrid = $("ngfw-feeds-grid");
    if (feedsGrid) {
      feedsGrid.innerHTML = feeds
        .map(
          (f) => `
          <label class="ngfw-app-card ${f.enabled ? "blocked" : ""}" data-feed-card="${escapeHtml(f.id)}">
            <div>
              <strong style="display:block;font-size:13px">${escapeHtml(f.label)}</strong>
              <small style="color:var(--text-secondary);display:block;margin-top:2px;line-height:1.35">${escapeHtml(f.description)}</small>
              <span class="mono" style="font-size:10.5px;color:var(--text-muted)">${escapeHtml(f.category)} · ${Number(f.count || 0).toLocaleString("pt-BR")} em cache</span>
            </div>
            <input type="checkbox" name="ngfw-feed" value="${escapeHtml(f.id)}" ${f.enabled ? "checked" : ""} />
          </label>`
        )
        .join("");
    }
  }

  function fillNgfwCrowdsec(cs) {
    if (!cs) return;
    const cfg = cs.config || {};
    const sys = cs.system || {};
    const decisions = cs.decisions || [];
    const cols = cs.collections || [];

    $("ngfw-cs-hero")?.classList.toggle("active", sys.engine_state === "active");
    $("ngfw-cs-chips").innerHTML = [
      `<span class="badge ${sys.engine_installed ? "badge-accept" : "badge-neutral"}">Engine: ${sys.engine_installed ? escapeHtml(sys.engine_state) : "não instalado"}</span>`,
      `<span class="badge ${sys.bouncer_installed ? "badge-accept" : "badge-neutral"}">Bouncer: ${sys.bouncer_installed ? escapeHtml(sys.bouncer_state) : "não instalado"}</span>`,
      sys.version ? `<span class="badge badge-neutral mono">${escapeHtml(sys.version)}</span>` : "",
    ].join("");
    $("ngfw-cs-helper")?.classList.toggle("hidden", Boolean(sys.engine_installed && sys.bouncer_installed));

    $("ngfw-cs-enabled").checked = Boolean(cfg.enabled);
    $("ngfw-cs-suri").checked = Boolean(cfg.acquire_suricata);
    $("ngfw-cs-ssh").checked = Boolean(cfg.acquire_ssh);
    $("ngfw-cs-squid").checked = Boolean(cfg.acquire_squid);
    $("ngfw-cs-duration").value = cfg.default_ban_duration || "4h";
    $("ngfw-cs-acquis-preview").textContent = cs.acquis_yaml || "";
    $("ngfw-cs-dec-count").textContent = `${decisions.length} decisões`;

    const tbody = $("ngfw-cs-decisions-tbody");
    if (tbody) {
      tbody.innerHTML = decisions.length
        ? decisions
            .map(
              (d) => `
              <tr>
                <td class="mono">${escapeHtml(d.value)}</td>
                <td><span class="badge badge-drop">${escapeHtml(d.type)}</span></td>
                <td>${escapeHtml(d.origin)}</td>
                <td class="mono" style="font-size:11.5px">${escapeHtml(d.scenario)}</td>
                <td class="mono">${escapeHtml(d.duration)}</td>
                <td><button type="button" class="btn btn-ghost btn-sm" data-cs-unban="${escapeHtml(d.value)}">Desbanir</button></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:16px">${sys.cscli_installed ? "Nenhuma decisão ativa no momento." : "CrowdSec não está instalado neste servidor."}</td></tr>`;
    }

    const colEl = $("ngfw-cs-collections");
    if (colEl) {
      colEl.innerHTML = cols.length
        ? cols.map((c) => `<span class="pkg-cat-badge" title="${escapeHtml(c.description || "")}">${escapeHtml(c.name)} ${escapeHtml(c.version || "")}</span>`).join("")
        : `<span style="color:var(--text-muted);font-size:12.5px">Nenhuma coleção listada ainda.</span>`;
    }
  }

  function fillNgfwZeekSiem(zk) {
    if (!zk) return;
    const cfg = zk.config || {};
    const sys = zk.system || {};

    $("ngfw-zk-hero")?.classList.toggle("active", Boolean(zk.system?.zeek_service_state === "active"));
    $("ngfw-zk-chips").innerHTML = [
      `<span class="badge ${sys.zeek_installed ? "badge-accept" : "badge-neutral"}">Zeek: ${sys.zeek_installed ? escapeHtml(sys.zeek_service_state) : "não instalado"}</span>`,
      sys.zeek_version ? `<span class="badge badge-neutral mono">${escapeHtml(sys.zeek_version)}</span>` : "",
      `<span class="badge badge-neutral">${(zk.available_logs || []).length} arquivos de log</span>`,
    ].join("");
    $("ngfw-zk-helper")?.classList.toggle("hidden", Boolean(sys.zeek_installed));

    $("ngfw-zk-enabled").checked = Boolean(cfg.zeek_enabled);
    $("ngfw-zk-iface").value = cfg.zeek_interface || "eth0";
    $("ngfw-zk-preview").textContent = zk.local_zeek || "";

    $("ngfw-siem-hero")?.classList.toggle("active", Boolean(cfg.siem_enabled && cfg.siem_host));
    $("ngfw-siem-chips").innerHTML = [
      `<span class="badge ${cfg.siem_enabled ? "badge-accept" : "badge-neutral"}">Forwarder: ${cfg.siem_enabled ? "ATIVO" : "OFF"}</span>`,
      `<span class="badge ${sys.wazuh_agent_installed ? "badge-accept" : "badge-neutral"}">Wazuh Agent: ${sys.wazuh_agent_installed ? escapeHtml(sys.wazuh_agent_state) : "não instalado"}</span>`,
      `<span class="badge badge-neutral mono">${escapeHtml(String(cfg.siem_format || "gelf").toUpperCase())} / ${escapeHtml(String(cfg.siem_protocol || "udp").toUpperCase())}</span>`,
    ].join("");

    $("ngfw-siem-enabled").checked = Boolean(cfg.siem_enabled);
    $("ngfw-siem-format").value = cfg.siem_format === "syslog_json" ? "syslog_json" : "gelf";
    $("ngfw-siem-proto").value = cfg.siem_protocol === "tcp" ? "tcp" : "udp";
    $("ngfw-siem-host").value = cfg.siem_host || "";
    $("ngfw-siem-port").value = cfg.siem_port || 12201;
    const sources = new Set(cfg.siem_sources || []);
    document.querySelectorAll('input[name="ngfw-siem-src"]').forEach((cb) => {
      cb.checked = sources.has(cb.value);
    });
    $("ngfw-siem-preview").textContent = zk.sample_siem_payload || "";
  }

  async function loadZeekLogs() {
    const logType = $("ngfw-zk-log-type")?.value || "conn";
    const search = $("ngfw-zk-search")?.value?.trim() || "";
    const tbody = $("ngfw-zk-tbody");
    const topEl = $("ngfw-zk-top-sources");
    if (!tbody) return;
    try {
      const qs = new URLSearchParams({ log_type: logType, limit: "120", search });
      const res = await api(`/api/ngfw/zeek/logs?${qs.toString()}`);
      if (topEl) {
        topEl.innerHTML = (res.top_sources || []).length
          ? `<span style="font-size:11.5px;color:var(--text-muted);align-self:center">Top origens:</span>` +
            res.top_sources.map((s) => `<span class="pkg-cat-badge mono">${escapeHtml(s.ip)} (${s.count})</span>`).join("")
          : "";
      }
      tbody.innerHTML = (res.entries || []).length
        ? res.entries
            .map(
              (e) => `
              <tr>
                <td class="mono" style="font-size:11.5px;white-space:nowrap">${escapeHtml(e.timestamp || "—")}</td>
                <td class="mono">${escapeHtml(e.src_ip || "—")}</td>
                <td class="mono">${escapeHtml(e.dst_ip || "—")}${e.dst_port ? `:${escapeHtml(e.dst_port)}` : ""}</td>
                <td><span class="badge badge-neutral">${escapeHtml(String(e.proto || "").toUpperCase())}</span></td>
                <td class="mono" style="font-size:11.5px">${escapeHtml(e.detail || "—")}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:16px">${res.file_exists ? "Nenhum registro encontrado para o filtro." : `Arquivo ${escapeHtml(logType)}.log ainda não existe neste servidor.`}</td></tr>`;
    } catch (err) {
      toast(err.message || "Falha ao carregar logs do Zeek.", "error");
    }
  }

  async function renderNgfwView() {
    const data = await api("/api/ngfw/overview");
    state.ngfwData = data;
    renderNgfwLayersBar(data);
    fillNgfwL7(data.lan_l7);
    fillNgfwCrowdsec(data.crowdsec);
    fillNgfwZeekSiem(data.zeek_siem);
    switchNgfwTab(state.ngfwTab || "l7");
  }

  function bindV7Events() {
    $("ngfw-tabs")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-ngfw-tab]");
      if (!btn) return;
      switchNgfwTab(btn.dataset.ngfwTab);
    });
    $("btn-ngfw-refresh")?.addEventListener("click", () => renderNgfwView().catch((err) => toast(err.message, "error")));
    $("btn-ngfw-goto-packages")?.addEventListener("click", () => switchView("packages"));

    // Visual highlight on L7 app/feed checkbox toggle
    $("ngfw-apps-grid")?.addEventListener("change", (e) => {
      const cb = e.target.closest('input[name="ngfw-app"]');
      if (cb) cb.closest(".ngfw-app-card")?.classList.toggle("blocked", cb.checked);
    });
    $("ngfw-feeds-grid")?.addEventListener("change", (e) => {
      const cb = e.target.closest('input[name="ngfw-feed"]');
      if (cb) cb.closest(".ngfw-app-card")?.classList.toggle("blocked", cb.checked);
    });

    $("btn-ngfw-apps-clear")?.addEventListener("click", () => {
      document.querySelectorAll('input[name="ngfw-app"]').forEach((cb) => {
        cb.checked = false;
        cb.closest(".ngfw-app-card")?.classList.remove("blocked");
      });
    });
    $("btn-ngfw-apps-prod")?.addEventListener("click", () => {
      const corp = new Set(["gambling", "crypto_mining", "ads_trackers", "adult", "p2p_proxy"]);
      document.querySelectorAll('input[name="ngfw-app"]').forEach((cb) => {
        cb.checked = corp.has(cb.value);
        cb.closest(".ngfw-app-card")?.classList.toggle("blocked", cb.checked);
      });
      toast("Preset corporativo selecionado. Clique em Salvar e Aplicar.", "info");
    });

    const parseLines = (txt) =>
      String(txt || "")
        .split(/[\r\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

    $("ngfw-l7-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const body = {
          enabled: Boolean($("ngfw-l7-enabled").checked),
          sinkhole_ip: $("ngfw-l7-sinkhole").value,
          blocked_apps: [...document.querySelectorAll('input[name="ngfw-app"]:checked')].map((i) => i.value),
          dnsbl_feeds: [...document.querySelectorAll('input[name="ngfw-feed"]:checked')].map((i) => i.value),
          custom_blocked_domains: parseLines($("ngfw-l7-custom").value),
          whitelist_domains: parseLines($("ngfw-l7-whitelist").value),
        };
        const res = await api("/api/ngfw/l7", { method: "PUT", body: JSON.stringify(body) });
        fillNgfwL7(res.status);
        if (state.ngfwData) {
          state.ngfwData.lan_l7 = res.status;
          renderNgfwLayersBar(state.ngfwData);
        }
        toast((res.notes && res.notes[0]) || "Camada 7 & DNSBL atualizada.", "success");
      } catch (err) {
        toast(err.message || "Falha ao salvar política L7/DNSBL.", "error");
      }
    });

    $("btn-ngfw-refresh-feeds")?.addEventListener("click", async () => {
      toast("Sincronizando feeds DNSBL selecionados…", "info");
      try {
        const res = await api("/api/ngfw/l7/refresh-feeds", { method: "POST" });
        fillNgfwL7(res.status);
        if (state.ngfwData) {
          state.ngfwData.lan_l7 = res.status;
          renderNgfwLayersBar(state.ngfwData);
        }
        const okCount = Object.values(res.results || {}).filter((r) => r.ok).length;
        toast(`Feeds sincronizados: ${okCount}/${Object.keys(res.results || {}).length}.`, okCount > 0 ? "success" : "warning");
      } catch (err) {
        toast(err.message || "Falha ao sincronizar feeds DNSBL.", "error");
      }
    });

    // CrowdSec
    $("ngfw-cs-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const body = {
          enabled: Boolean($("ngfw-cs-enabled").checked),
          acquire_suricata: Boolean($("ngfw-cs-suri").checked),
          acquire_ssh: Boolean($("ngfw-cs-ssh").checked),
          acquire_squid: Boolean($("ngfw-cs-squid").checked),
          default_ban_duration: $("ngfw-cs-duration").value.trim() || "4h",
        };
        const res = await api("/api/ngfw/crowdsec", { method: "PUT", body: JSON.stringify(body) });
        fillNgfwCrowdsec(res.status);
        if (state.ngfwData) {
          state.ngfwData.crowdsec = res.status;
          renderNgfwLayersBar(state.ngfwData);
        }
        toast((res.notes && res.notes[0]) || "Configuração CrowdSec salva.", "success");
      } catch (err) {
        toast(err.message || "Falha ao salvar CrowdSec.", "error");
      }
    });

    $("ngfw-cs-ban-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const body = {
          ip: $("ngfw-cs-ban-ip").value.trim(),
          duration: $("ngfw-cs-ban-dur").value.trim() || "4h",
          reason: $("ngfw-cs-ban-reason").value.trim() || "FW manual ban",
        };
        const res = await api("/api/ngfw/crowdsec/decisions", { method: "POST", body: JSON.stringify(body) });
        fillNgfwCrowdsec(res.status);
        $("ngfw-cs-ban-ip").value = "";
        toast("IP/CIDR banido no CrowdSec.", "success");
      } catch (err) {
        toast(err.message || "Falha ao adicionar banimento CrowdSec.", "error");
      }
    });

    $("ngfw-cs-decisions-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-cs-unban]");
      if (!btn) return;
      const ip = btn.dataset.csUnban;
      try {
        const res = await api(`/api/ngfw/crowdsec/decisions?ip=${encodeURIComponent(ip)}`, { method: "DELETE" });
        fillNgfwCrowdsec(res.status);
        toast(`Banimento removido: ${ip}`, "success");
      } catch (err) {
        toast(err.message || "Falha ao desbanir IP.", "error");
      }
    });

    $("btn-ngfw-cs-hub")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/ngfw/crowdsec/hub-update", { method: "POST" });
        toast(res.ok ? "Hub do CrowdSec atualizado!" : res.output || "CrowdSec indisponível.", res.ok ? "success" : "warning");
      } catch (err) {
        toast(err.message || "Erro ao atualizar Hub CrowdSec.", "error");
      }
    });

    // Zeek
    $("ngfw-zk-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const cur = state.ngfwData?.zeek_siem?.config || {};
        const body = {
          zeek_enabled: Boolean($("ngfw-zk-enabled").checked),
          zeek_interface: $("ngfw-zk-iface").value.trim() || "eth0",
          siem_enabled: Boolean(cur.siem_enabled),
          siem_format: cur.siem_format || "gelf",
          siem_protocol: cur.siem_protocol || "udp",
          siem_host: cur.siem_host || "",
          siem_port: Number(cur.siem_port || 12201),
          siem_sources: cur.siem_sources || ["audit", "suricata", "crowdsec", "zeek", "dnsbl"],
        };
        const res = await api("/api/ngfw/zeek-siem", { method: "PUT", body: JSON.stringify(body) });
        fillNgfwZeekSiem(res.status);
        if (state.ngfwData) {
          state.ngfwData.zeek_siem = res.status;
          renderNgfwLayersBar(state.ngfwData);
        }
        toast("Configuração do Zeek salva.", "success");
      } catch (err) {
        toast(err.message || "Falha ao salvar Zeek.", "error");
      }
    });
    $("btn-ngfw-zk-load")?.addEventListener("click", loadZeekLogs);
    $("ngfw-zk-log-type")?.addEventListener("change", loadZeekLogs);

    // SIEM
    $("ngfw-siem-format")?.addEventListener("change", (e) => {
      const portEl = $("ngfw-siem-port");
      if (portEl && (portEl.value === "12201" || portEl.value === "514")) {
        portEl.value = e.target.value === "gelf" ? "12201" : "514";
      }
    });

    $("ngfw-siem-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const cur = state.ngfwData?.zeek_siem?.config || {};
        const body = {
          zeek_enabled: Boolean(cur.zeek_enabled),
          zeek_interface: cur.zeek_interface || "eth0",
          siem_enabled: Boolean($("ngfw-siem-enabled").checked),
          siem_format: $("ngfw-siem-format").value,
          siem_protocol: $("ngfw-siem-proto").value,
          siem_host: $("ngfw-siem-host").value.trim(),
          siem_port: Number($("ngfw-siem-port").value || 12201),
          siem_sources: [...document.querySelectorAll('input[name="ngfw-siem-src"]:checked')].map((i) => i.value),
        };
        const res = await api("/api/ngfw/zeek-siem", { method: "PUT", body: JSON.stringify(body) });
        fillNgfwZeekSiem(res.status);
        if (state.ngfwData) {
          state.ngfwData.zeek_siem = res.status;
          renderNgfwLayersBar(state.ngfwData);
        }
        toast("Configuração SIEM salva.", "success");
      } catch (err) {
        toast(err.message || "Falha ao salvar SIEM.", "error");
      }
    });

    $("btn-ngfw-siem-test")?.addEventListener("click", async () => {
      const box = $("ngfw-siem-test-result");
      try {
        const res = await api("/api/ngfw/siem/test", { method: "POST" });
        if (box) {
          box.classList.remove("hidden");
          box.innerHTML = res.ok
            ? `<div><strong>Teste enviado com sucesso!</strong> ${escapeHtml(res.format.toUpperCase())}/${escapeHtml(res.protocol.toUpperCase())} → <code>${escapeHtml(res.target)}</code> (${res.bytes} bytes em ${res.latency_ms} ms).</div>`
            : `<div><strong>Falha no envio SIEM:</strong> ${escapeHtml(res.error || "Verifique host/porta e conectividade.")}</div>`;
        }
        toast(res.ok ? "Evento de teste enviado ao SIEM!" : "Falha ao enviar teste SIEM.", res.ok ? "success" : "error");
      } catch (err) {
        if (box) {
          box.classList.remove("hidden");
          box.innerHTML = `<div><strong>Erro:</strong> ${escapeHtml(err.message || "Configure um host SIEM válido e salve antes de testar.")}</div>`;
        }
        toast(err.message || "Configure host/porta SIEM antes de testar.", "warning");
      }
    });
  }

  // --- FW v8.0 Phase 3: eBPF / XDP Fast-Path & Anti-DDoS ---

  function renderXdpPane(data) {
    if (!data) return;
    const cfg = data.config || {};
    const tc = data.toolchain || {};
    const st = data.stats || {};
    const attached = st.attached || {};
    const counters = st.counters || {};
    const maps = st.map_entries || {};
    const ifacesList = Object.values(attached);

    if ($("xdp-kpi-state")) {
      $("xdp-kpi-state").textContent = data.active ? (cfg.dry_run ? "MONITOR" : "ATIVO") : "INATIVO";
      const modes = [...new Set(ifacesList.map((i) => String(i.mode || "generic").toUpperCase()))].join("/");
      $("xdp-kpi-mode").textContent = data.active
        ? `Acoplado em ${ifacesList.length} NIC(s) · ${modes || cfg.mode}`
        : `Modo configurado: ${cfg.mode || "auto"}`;
    }
    if ($("xdp-kpi-drops")) {
      $("xdp-kpi-drops").textContent = Number(st.total_drops || 0).toLocaleString("pt-BR");
      $("xdp-kpi-drop-bytes").textContent = `${formatBytes(Number(st.drop_bytes || 0))} descartados na NIC`;
    }
    if ($("xdp-kpi-pps")) {
      $("xdp-kpi-pps").textContent = `${Number(st.drop_pps || 0).toLocaleString("pt-BR")} pkt/s`;
      $("xdp-kpi-pass").textContent = `${Number(counters.pass?.packets || 0).toLocaleString("pt-BR")} pkt liberados (XDP_PASS)`;
    }
    if ($("xdp-kpi-maps")) {
      const mTotal = Number(maps.blacklist_hash || 0) + Number(maps.blacklist_lpm || 0) + Number(maps.whitelist_lpm || 0);
      $("xdp-kpi-maps").textContent = mTotal.toLocaleString("pt-BR");
      $("xdp-kpi-maps-sub").textContent = `${maps.blacklist_hash || 0} hash · ${maps.blacklist_lpm || 0} LPM · ${maps.whitelist_lpm || 0} WL`;
    }

    const pills = $("xdp-toolchain-pills");
    if (pills) {
      const chip = (ok, label) => `<span class="prtg-status-pill ${ok ? "up" : "down"}">● ${escapeHtml(label)}</span>`;
      pills.innerHTML = [
        chip(tc.clang_installed, "clang"),
        chip(tc.llvm_installed, "llvm"),
        chip(tc.bpftool_installed, "bpftool"),
        chip(tc.libbpf_headers, "libbpf-dev"),
        chip(tc.bpffs_available, "/sys/fs/bpf"),
        chip(tc.object_exists, "fw_xdp.o"),
      ].join("");
    }

    if ($("xdp-enabled")) $("xdp-enabled").checked = Boolean(cfg.enabled);
    if ($("xdp-dry-run")) $("xdp-dry-run").checked = Boolean(cfg.dry_run);
    if ($("xdp-mode")) $("xdp-mode").value = cfg.mode || "auto";
    if ($("xdp-interfaces")) $("xdp-interfaces").value = (cfg.interfaces || []).join(", ");
    if ($("xdp-sync-crowdsec")) $("xdp-sync-crowdsec").checked = cfg.sync_crowdsec !== false;
    if ($("xdp-sync-bans")) $("xdp-sync-bans").checked = cfg.sync_ips_bans !== false;
    if ($("xdp-sync-feeds")) $("xdp-sync-feeds").checked = cfg.sync_ips_feeds !== false;
    if ($("xdp-sync-geoip")) $("xdp-sync-geoip").checked = cfg.sync_geoip !== false;
    if ($("xdp-syn-guard")) $("xdp-syn-guard").checked = Boolean(cfg.syn_guard_enabled);
    if ($("xdp-syn-limit")) $("xdp-syn-limit").value = String(cfg.syn_pps_limit || 5000);
    if ($("xdp-drop-malformed")) $("xdp-drop-malformed").checked = cfg.drop_malformed !== false;

    const metaEl = $("xdp-last-meta");
    if (metaEl) {
      const parts = [];
      if (cfg.last_build_at) parts.push(`build: ${cfg.last_build_at}`);
      if (cfg.last_sync_at) parts.push(`sync: ${cfg.last_sync_at}`);
      if (cfg.last_error) parts.push(`erro: ${cfg.last_error}`);
      metaEl.textContent = parts.length ? parts.join(" · ") : `Kernel ${tc.kernel || "—"} · Alvos auto: ${(data.resolved_interfaces || []).join(", ") || "nenhum"}`;
    }

    const tbody = $("xdp-attached-tbody");
    if (tbody) {
      tbody.innerHTML = ifacesList.length
        ? ifacesList
            .map(
              (it) =>
                `<tr><td class="mono"><strong>${escapeHtml(it.interface)}</strong></td><td><span class="badge ${it.mode === "drv" ? "badge-accept" : "badge-neutral"}">${escapeHtml(String(it.mode || "generic").toUpperCase())}</span></td><td class="mono">${escapeHtml(String(it.id ?? "—"))}</td><td class="mono">${escapeHtml(it.name || "fw_xdp")}</td></tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Nenhuma interface acoplada ao XDP.</td></tr>`;
    }

    const cntEl = $("xdp-counters-list");
    if (cntEl) {
      const labels = [
        ["rx_total", "Total RX (inspecionados)"],
        ["pass", "XDP_PASS (liberados)"],
        ["whitelist", "Whitelist Bypass"],
        ["drop_hash", "DROP Hash /32 (CrowdSec/Suricata)"],
        ["drop_lpm", "DROP LPM CIDR (Feeds/GeoIP)"],
        ["drop_syn", "DROP SYN-Flood (borda)"],
        ["drop_malformed", "DROP IPv4 Malformado"],
      ];
      cntEl.innerHTML = labels
        .map(([k, lbl]) => {
          const c = counters[k] || { packets: 0, bytes: 0 };
          return `<div class="cc-stat-row"><span>${escapeHtml(lbl)}</span><strong class="mono">${Number(c.packets || 0).toLocaleString("pt-BR")} pkt · ${formatBytes(Number(c.bytes || 0))}</strong></div>`;
        })
        .join("");
    }
  }

  async function loadXdpStatus() {
    try {
      const data = await api("/api/xdp");
      renderXdpPane(data);
    } catch (err) {
      toast(err.message || "Falha ao consultar eBPF/XDP.", "error");
    }
  }

  function bindXdpEvents() {
    $("xdp-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const rawIfs = ($("xdp-interfaces")?.value || "").split(",").map((s) => s.trim()).filter(Boolean);
        const body = {
          enabled: Boolean($("xdp-enabled")?.checked),
          dry_run: Boolean($("xdp-dry-run")?.checked),
          mode: $("xdp-mode")?.value || "auto",
          interfaces: rawIfs,
          sync_crowdsec: Boolean($("xdp-sync-crowdsec")?.checked),
          sync_ips_bans: Boolean($("xdp-sync-bans")?.checked),
          sync_ips_feeds: Boolean($("xdp-sync-feeds")?.checked),
          sync_geoip: Boolean($("xdp-sync-geoip")?.checked),
          syn_guard_enabled: Boolean($("xdp-syn-guard")?.checked),
          syn_pps_limit: Number($("xdp-syn-limit")?.value || 5000),
          drop_malformed: Boolean($("xdp-drop-malformed")?.checked),
        };
        const res = await api("/api/xdp/settings", { method: "PUT", body: JSON.stringify(body) });
        renderXdpPane(res.status);
        if (res.result?.ok) {
          toast(body.enabled ? "eBPF/XDP acoplado e sincronizado!" : "eBPF/XDP desativado com sucesso.", "success");
        } else {
          toast(res.result?.error || "Configuração salva com aviso no XDP.", "warning");
        }
      } catch (err) {
        toast(err.message || "Erro ao aplicar XDP.", "error");
      }
    });

    $("btn-xdp-build")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/xdp/build", { method: "POST" });
        toast(`fw_xdp.o compilado (${res.size_bytes || 0} bytes).`, "success");
        await loadXdpStatus();
      } catch (err) {
        toast(err.message || "Falha ao compilar fw_xdp.c.", "error");
      }
    });

    $("btn-xdp-sync")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/xdp/sync", { method: "POST" });
        renderXdpPane(res.status);
        toast(
          res.sync?.ok
            ? `Mapas sincronizados (${res.sync.blacklist_hash || 0} hash, ${res.sync.blacklist_lpm || 0} LPM).`
            : res.sync?.reason || "Mapas XDP ainda não ativos.",
          res.sync?.ok ? "success" : "warning"
        );
      } catch (err) {
        toast(err.message || "Erro ao sincronizar BPF Maps.", "error");
      }
    });

    $("btn-xdp-detach")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/xdp/detach", { method: "POST", body: JSON.stringify({ interfaces: [] }) });
        renderXdpPane(res.status);
        toast("XDP desacoplado das interfaces.", "success");
      } catch (err) {
        toast(err.message || "Erro ao desacoplar XDP.", "error");
      }
    });
  }

  // --- FW v8.0 Phase 4: Autonomous Local SOAR & nDPI Layer-7 DPI ---

  function renderSoarPane(data) {
    if (!data) return;
    const cfg = data.config || {};
    const st = data.stats || {};
    const srcs = data.sources || {};
    state.soarCfg = cfg;

    if ($("soar-kpi-state")) $("soar-kpi-state").textContent = st.enabled ? (st.dry_run ? "DRY-RUN" : "ATIVO") : "INATIVO";
    if ($("soar-kpi-mode")) $("soar-kpi-mode").textContent = st.dry_run ? "Modo: Simulação (não bloqueia)" : "Modo: Contenção Ativa";
    if ($("soar-kpi-events")) $("soar-kpi-events").textContent = Number(st.events_processed || 0).toLocaleString("pt-BR");
    if ($("soar-kpi-sources")) $("soar-kpi-sources").textContent = `EVE: ${srcs.eve_exists ? "OK" : "—"} · Zeek: ${srcs.zeek_dir_exists ? "OK" : "—"}`;
    if ($("soar-kpi-incidents")) $("soar-kpi-incidents").textContent = Number(st.incidents_total || 0).toLocaleString("pt-BR");
    if ($("soar-kpi-quarantine")) $("soar-kpi-quarantine").textContent = Number(st.quarantined_count || 0);
    if ($("soar-kpi-bans")) $("soar-kpi-bans").textContent = `${st.quarantined_count || 0} quarentenas · ${st.xdp_bans_count || 0} bans XDP`;

    if ($("soar-enabled")) $("soar-enabled").checked = Boolean(cfg.enabled);
    if ($("soar-dry-run")) $("soar-dry-run").checked = cfg.dry_run !== false;
    if ($("soar-pb-dns")) $("soar-pb-dns").checked = cfg.pb_dns_tunnel_enabled !== false;
    if ($("soar-pb-beacon")) $("soar-pb-beacon").checked = cfg.pb_c2_beacon_enabled !== false;
    if ($("soar-pb-exploit")) $("soar-pb-exploit").checked = cfg.pb_exploit_xdp_enabled !== false;
    if ($("soar-pb-exfil")) $("soar-pb-exfil").checked = cfg.pb_exfil_enabled !== false;
    if ($("soar-quarantine-ttl")) $("soar-quarantine-ttl").value = String(cfg.quarantine_ttl_minutes || 60);
    if ($("soar-exfil-mb")) $("soar-exfil-mb").value = String(cfg.exfil_mb_threshold || 250);
    if ($("soar-business-hours")) $("soar-business-hours").value = cfg.business_hours || "08:00-19:00";
    if ($("soar-auto-quarantine-exfil")) $("soar-auto-quarantine-exfil").checked = Boolean(cfg.auto_quarantine_exfil);

    const qBody = $("soar-quarantine-tbody");
    const qList = data.quarantined || [];
    if (qBody) {
      qBody.innerHTML = qList.length
        ? qList
            .map(
              (q) =>
                `<tr><td class="mono"><strong>${escapeHtml(q.ip)}</strong></td><td>${escapeHtml(q.playbook || "")}</td><td class="mono">${escapeHtml(q.ttl || "—")}</td><td><button type="button" class="btn btn-secondary btn-xs" data-soar-release-q="${escapeHtml(q.ip)}">Liberar</button></td></tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Nenhum host em quarentena.</td></tr>`;
    }

    const bBody = $("soar-bans-tbody");
    const bList = data.xdp_bans || [];
    if (bBody) {
      bBody.innerHTML = bList.length
        ? bList
            .map(
              (b) =>
                `<tr><td class="mono"><strong>${escapeHtml(b.ip)}</strong></td><td class="mono">${b.hits || 1}x</td><td class="mono">${escapeHtml(b.ttl || "—")}</td><td><button type="button" class="btn btn-secondary btn-xs" data-soar-release-ban="${escapeHtml(b.ip)}">Desbanir</button></td></tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Nenhum ban progressivo ativo.</td></tr>`;
    }

    const iBody = $("soar-incidents-tbody");
    const iList = data.incidents || [];
    if (iBody) {
      iBody.innerHTML = iList.length
        ? iList
            .map((inc) => {
              const t = String(inc.timestamp || "").slice(11, 19) || "—";
              const tag = inc.simulated ? " (SIM)" : inc.dry_run ? " (DRY)" : "";
              return `<tr><td class="mono">${escapeHtml(t)}</td><td>${escapeHtml(inc.playbook || "")}</td><td class="mono">${escapeHtml(inc.target_ip || "")}</td><td><span class="badge ${inc.severity === "critical" ? "badge-drop" : "badge-neutral"}">${escapeHtml((inc.action || "") + tag)}</span></td><td>${escapeHtml(inc.detail || "")}</td></tr>`;
            })
            .join("")
        : `<tr><td colspan="5" class="empty-cell">Nenhum incidente registrado ainda.</td></tr>`;
    }
  }

  async function loadSoarStatus() {
    try {
      const data = await api("/api/soar");
      renderSoarPane(data);
    } catch (err) {
      toast(err.message || "Falha ao carregar SOAR.", "error");
    }
  }

  function bindSoarEvents() {
    $("soar-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const cur = state.soarCfg || {};
        const body = {
          ...cur,
          enabled: Boolean($("soar-enabled")?.checked),
          dry_run: Boolean($("soar-dry-run")?.checked),
          pb_dns_tunnel_enabled: Boolean($("soar-pb-dns")?.checked),
          pb_c2_beacon_enabled: Boolean($("soar-pb-beacon")?.checked),
          pb_exploit_xdp_enabled: Boolean($("soar-pb-exploit")?.checked),
          pb_exfil_enabled: Boolean($("soar-pb-exfil")?.checked),
          quarantine_ttl_minutes: Number($("soar-quarantine-ttl")?.value || 60),
          exfil_mb_threshold: Number($("soar-exfil-mb")?.value || 250),
          business_hours: ($("soar-business-hours")?.value || "08:00-19:00").trim(),
          auto_quarantine_exfil: Boolean($("soar-auto-quarantine-exfil")?.checked),
        };
        const res = await api("/api/soar/settings", { method: "PUT", body: JSON.stringify(body) });
        renderSoarPane(res);
        toast("Playbooks SOAR salvos!", "success");
      } catch (err) {
        toast(err.message || "Erro ao salvar SOAR.", "error");
      }
    });

    $("btn-soar-sim-ssh")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/soar/simulate", { method: "POST", body: JSON.stringify({ playbook: "exploit_ssh_xdp", target_ip: "198.51.100.77" }) });
        renderSoarPane(res.status);
        toast("Simulação Exploit/SSH registrada!", "info");
      } catch (err) {
        toast(err.message || "Erro na simulação.", "error");
      }
    });

    $("btn-soar-sim-dns")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/soar/simulate", { method: "POST", body: JSON.stringify({ playbook: "dns_tunneling", target_ip: "10.10.20.99" }) });
        renderSoarPane(res.status);
        toast("Simulação DNS Tunneling registrada!", "info");
      } catch (err) {
        toast(err.message || "Erro na simulação.", "error");
      }
    });

    $("btn-soar-clear")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/soar/incidents/clear", { method: "POST" });
        renderSoarPane(res);
        toast("Histórico de incidentes limpo.", "success");
      } catch (err) {
        toast(err.message || "Erro ao limpar incidentes.", "error");
      }
    });

    $("ngfw-pane-soar")?.addEventListener("click", async (e) => {
      const rq = e.target.closest("[data-soar-release-q]");
      if (rq) {
        try {
          const res = await api(`/api/soar/quarantine/${encodeURIComponent(rq.dataset.soarReleaseQ)}`, { method: "DELETE" });
          renderSoarPane(res.status);
          toast(`Host ${rq.dataset.soarReleaseQ} liberado da quarentena.`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const rb = e.target.closest("[data-soar-release-ban]");
      if (rb) {
        try {
          const res = await api(`/api/soar/bans/${encodeURIComponent(rb.dataset.soarReleaseBan)}`, { method: "DELETE" });
          renderSoarPane(res.status);
          toast(`IP ${rb.dataset.soarReleaseBan} removido do ban SOAR/XDP.`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });
  }

  function renderNdpiPane(data) {
    if (!data) return;
    const cfg = data.config || {};
    const sys = data.system || {};
    const scan = data.last_scan || {};
    const catalog = data.catalog || [];
    const polMap = {};
    (cfg.policies || []).forEach((p) => {
      polMap[String(p.protocol || "").toLowerCase()] = p;
    });

    if ($("ndpi-kpi-state")) $("ndpi-kpi-state").textContent = cfg.enabled ? "ATIVO" : "INATIVO";
    if ($("ndpi-kpi-bin")) $("ndpi-kpi-bin").textContent = sys.installed ? "ndpiReader instalado" : "Instale libndpi-bin";
    if ($("ndpi-kpi-protos")) $("ndpi-kpi-protos").textContent = String(scan.detected_count || 0);
    if ($("ndpi-kpi-flows")) $("ndpi-kpi-flows").textContent = `${scan.total_flows || 0} fluxos na última varredura`;
    if ($("ndpi-kpi-policies")) $("ndpi-kpi-policies").textContent = String((cfg.policies || []).length);
    if ($("ndpi-kpi-iface")) $("ndpi-kpi-iface").textContent = cfg.interface || data.resolved_interface || "—";
    if ($("ndpi-kpi-last")) $("ndpi-kpi-last").textContent = cfg.last_scan_at ? String(cfg.last_scan_at).slice(11, 19) : "Sem varredura recente";

    if ($("ndpi-enabled")) $("ndpi-enabled").checked = Boolean(cfg.enabled);
    if ($("ndpi-interface")) $("ndpi-interface").value = cfg.interface || "";
    if ($("ndpi-scan-sec")) $("ndpi-scan-sec").value = String(cfg.scan_seconds || 5);

    const catEl = $("ndpi-catalog-list");
    if (catEl) {
      catEl.innerHTML = catalog
        .map((item) => {
          const cur = polMap[item.id.toLowerCase()];
          const act = cur ? cur.action : "";
          return `
            <div class="cc-stat-row" style="gap:10px;align-items:center">
              <div style="flex:1">
                <strong>${escapeHtml(item.label)}</strong>
                <div class="panel-subtitle">${escapeHtml(item.category)}</div>
              </div>
              <select class="ndpi-policy-select" data-proto="${escapeHtml(item.id)}" style="width:auto;min-width:140px">
                <option value="" ${act === "" ? "selected" : ""}>Sem política</option>
                <option value="alert" ${act === "alert" ? "selected" : ""}>Monitorar</option>
                <option value="drop" ${act === "drop" ? "selected" : ""}>Bloquear (DROP)</option>
                <option value="qos_high" ${act === "qos_high" ? "selected" : ""}>QoS Prioritário</option>
                <option value="qos_low" ${act === "qos_low" ? "selected" : ""}>QoS Baixo</option>
              </select>
            </div>`;
        })
        .join("");
    }

    const tbody = $("ndpi-protocols-tbody");
    const protos = scan.protocols || [];
    if (tbody) {
      tbody.innerHTML = protos.length
        ? protos
            .map(
              (p) =>
                `<tr><td><strong>${escapeHtml(p.full_name || p.protocol)}</strong></td><td class="mono">${Number(p.flows || 0)}</td><td class="mono">${formatBytes(Number(p.bytes || 0))}</td><td>${p.encrypted ? '<span class="badge badge-neutral">TLS/Enc</span>' : "—"}</td></tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Execute uma varredura para listar os protocolos reais da rede.</td></tr>`;
    }
  }

  async function loadNdpiStatus() {
    try {
      const data = await api("/api/ndpi");
      renderNdpiPane(data);
    } catch (err) {
      toast(err.message || "Falha ao carregar nDPI.", "error");
    }
  }

  function bindNdpiEvents() {
    $("ndpi-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const policies = [];
        document.querySelectorAll(".ndpi-policy-select").forEach((sel) => {
          if (sel.value) {
            policies.push({ protocol: sel.dataset.proto, action: sel.value, enabled: true });
          }
        });
        const body = {
          enabled: Boolean($("ndpi-enabled")?.checked),
          interface: ($("ndpi-interface")?.value || "").trim(),
          scan_seconds: Number($("ndpi-scan-sec")?.value || 5),
          policies,
        };
        const res = await api("/api/ndpi/settings", { method: "PUT", body: JSON.stringify(body) });
        renderNdpiPane(res.status);
        toast("Políticas nDPI salvas e aplicadas no nftables!", "success");
      } catch (err) {
        toast(err.message || "Erro ao salvar políticas nDPI.", "error");
      }
    });

    $("btn-ndpi-scan")?.addEventListener("click", async () => {
      try {
        toast("Executando captura DPI ao vivo via ndpiReader…", "info");
        const res = await api("/api/ndpi/scan", {
          method: "POST",
          body: JSON.stringify({
            interface: ($("ndpi-interface")?.value || "").trim(),
            duration_sec: Number($("ndpi-scan-sec")?.value || 5),
          }),
        });
        renderNdpiPane(res.status);
        toast(`Varredura nDPI concluída (${res.scan?.detected_count || 0} protocolos).`, "success");
      } catch (err) {
        toast(err.message || "Falha ao executar varredura nDPI.", "error");
      }
    });
  }

  // --- FW v8.0 Pilar 6: ZTNA (LDAP/AD) & Selective SSL Bump (CA/GPO) ---

  function renderZtnaPanes(data) {
    if (!data) return;
    const ldap = data.ldap || {};
    const sb = data.ssl_bump || {};
    const ca = data.ca || {};
    const sys = data.system || {};
    const gpo = data.gpo || {};

    // ZTNA KPIs
    if ($("ztna-kpi-state")) $("ztna-kpi-state").textContent = ldap.enabled ? "ATIVO" : "INATIVO";
    if ($("ztna-kpi-secret")) {
      $("ztna-kpi-secret").textContent = ldap.has_bind_password ? "Senha salva (root:proxy -W)" : "Sem senha de bind";
    }
    if ($("ztna-kpi-mappings")) $("ztna-kpi-mappings").textContent = String((ldap.group_mappings || []).length);
    if ($("ztna-kpi-bindings")) $("ztna-kpi-bindings").textContent = String((ldap.device_bindings || []).length);
    const helperOk = (sys.basic_ldap_auth_available ? 1 : 0) + (sys.ext_ldap_group_acl_available ? 1 : 0);
    if ($("ztna-kpi-helpers")) $("ztna-kpi-helpers").textContent = `${helperOk}/2`;
    if ($("ztna-kpi-ldaputils")) {
      $("ztna-kpi-ldaputils").textContent = sys.ldap_utils_installed ? "ldap-utils instalado" : "Instale ldap-utils";
    }

    // ZTNA Form
    if ($("ztna-ldap-enabled")) $("ztna-ldap-enabled").checked = Boolean(ldap.enabled);
    if ($("ztna-ldap-starttls")) $("ztna-ldap-starttls").checked = Boolean(ldap.starttls);
    if ($("ztna-ldap-verify-tls")) $("ztna-ldap-verify-tls").checked = ldap.verify_tls !== false;
    if ($("ztna-ldap-require-grp")) $("ztna-ldap-require-grp").checked = Boolean(ldap.require_group_membership);
    if ($("ztna-ldap-uri")) $("ztna-ldap-uri").value = ldap.server_uri || "";
    if ($("ztna-ldap-base-dn")) $("ztna-ldap-base-dn").value = ldap.base_dn || "";
    if ($("ztna-ldap-bind-dn")) $("ztna-ldap-bind-dn").value = ldap.bind_dn || "";
    if ($("ztna-ldap-user-attr")) $("ztna-ldap-user-attr").value = ldap.user_attr || "sAMAccountName";
    if ($("ztna-ldap-group-attr")) $("ztna-ldap-group-attr").value = ldap.group_attr || "memberOf";
    if ($("ztna-ldap-user-filter")) $("ztna-ldap-user-filter").value = ldap.user_filter || "(&(objectClass=person)(sAMAccountName=%s))";
    if ($("ztna-ldap-mappings")) {
      $("ztna-ldap-mappings").value = (ldap.group_mappings || [])
        .map((m) => `${m.ldap_group_dn}|${m.fw_group}`)
        .join("\n");
    }
    const bindings = ldap.device_bindings || [];
    if ($("ztna-device-bindings")) {
      $("ztna-device-bindings").value = bindings
        .map((b) => [b.username, b.mac, b.group || "padrao", b.hostname || ""].join(","))
        .join("\n");
    }
    const bTbody = $("ztna-bindings-tbody");
    if (bTbody) {
      bTbody.innerHTML = bindings.length
        ? bindings
            .map(
              (b) =>
                `<tr><td class="mono">${escapeHtml(b.username)}</td><td class="mono">${escapeHtml(b.mac)}</td><td>${escapeHtml(b.group || "padrao")}</td><td>${escapeHtml(b.hostname || "—")}</td></tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Nenhum vínculo de postura cadastrado.</td></tr>`;
    }

    // SSL Bump KPIs & CA details
    if ($("sslbump-kpi-state")) $("sslbump-kpi-state").textContent = sb.enabled ? "ATIVO" : "OFF (SNI)";
    if ($("sslbump-kpi-ca")) $("sslbump-kpi-ca").textContent = ca.exists ? "PRONTA" : "AUSENTE";
    if ($("sslbump-kpi-expiry")) $("sslbump-kpi-expiry").textContent = ca.not_after || "Gere a CA interna";
    if ($("sslbump-kpi-db")) $("sslbump-kpi-db").textContent = sys.ssl_db_initialized ? "INICIALIZADO" : "PENDENTE";
    if ($("sslbump-kpi-certgen")) {
      $("sslbump-kpi-certgen").textContent = sys.certgen_available ? "security_file_certgen OK" : "Helper ausente";
    }
    if ($("sslbump-kpi-bypass")) $("sslbump-kpi-bypass").textContent = String((sb.splice_bypass_domains || []).length);

    if ($("sslbump-ca-cn")) $("sslbump-ca-cn").value = sb.ca_cn || "FW Internal Inspection CA";
    if ($("sslbump-ca-org")) $("sslbump-ca-org").value = sb.ca_org || "FW Appliance";
    if ($("sslbump-ca-days")) $("sslbump-ca-days").value = String(sb.ca_days || 3650);
    if ($("sslbump-ca-fp")) $("sslbump-ca-fp").textContent = ca.sha256_fingerprint || "CA ainda não gerada.";
    if ($("sslbump-gpo-path")) $("sslbump-gpo-path").textContent = gpo.gpo_path || "—";
    if ($("sslbump-gpo-ps")) {
      $("sslbump-gpo-ps").textContent =
        `# Windows (PowerShell Admin / GPO):\n${gpo.powershell_install || ""}\n\n# Linux (Debian / Ubuntu):\n${gpo.linux_install || ""}`;
    }

    if ($("sslbump-enabled")) $("sslbump-enabled").checked = Boolean(sb.enabled);
    if ($("sslbump-cert-error-deny")) $("sslbump-cert-error-deny").checked = sb.sslproxy_cert_error_deny !== false;
    if ($("sslbump-db-mb")) $("sslbump-db-mb").value = String(sb.ssl_db_mb || 16);
    if ($("sslbump-bump-cats")) $("sslbump-bump-cats").value = (sb.bump_categories || []).join(",");
    if ($("sslbump-bump-domains")) $("sslbump-bump-domains").value = (sb.bump_domains || []).join("\n");
    if ($("sslbump-bypass-domains")) $("sslbump-bypass-domains").value = (sb.splice_bypass_domains || []).join("\n");
  }

  async function loadZtnaStatus() {
    try {
      const data = await api("/api/ztna");
      renderZtnaPanes(data);
    } catch (err) {
      toast(err.message || "Falha ao carregar ZTNA / SSL Bump.", "error");
    }
  }

  function bindZtnaEvents() {
    $("ztna-ldap-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const mappings = ($("ztna-ldap-mappings")?.value || "")
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
          .map((line) => {
            const [dn, fwg] = line.split("|").map((s) => (s || "").trim());
            return { ldap_group_dn: dn, fw_group: fwg || "padrao" };
          })
          .filter((m) => m.ldap_group_dn && m.fw_group);

        const device_bindings = ($("ztna-device-bindings")?.value || "")
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
          .map((line) => {
            const [username, mac, group, hostname] = line.split(",").map((s) => (s || "").trim());
            return { username, mac, group: group || "padrao", hostname: hostname || "", enabled: true };
          })
          .filter((b) => b.username && b.mac);

        const pw = $("ztna-ldap-bind-pw")?.value || "";
        const body = {
          enabled: Boolean($("ztna-ldap-enabled")?.checked),
          server_uri: ($("ztna-ldap-uri")?.value || "").trim(),
          base_dn: ($("ztna-ldap-base-dn")?.value || "").trim(),
          bind_dn: ($("ztna-ldap-bind-dn")?.value || "").trim(),
          bind_password: pw ? pw : null,
          user_attr: ($("ztna-ldap-user-attr")?.value || "sAMAccountName").trim(),
          group_attr: ($("ztna-ldap-group-attr")?.value || "memberOf").trim(),
          user_filter: ($("ztna-ldap-user-filter")?.value || "(&(objectClass=person)(sAMAccountName=%s))").trim(),
          starttls: Boolean($("ztna-ldap-starttls")?.checked),
          verify_tls: Boolean($("ztna-ldap-verify-tls")?.checked),
          require_group_membership: Boolean($("ztna-ldap-require-grp")?.checked),
          group_mappings: mappings,
          device_bindings,
        };
        const res = await api("/api/ztna/ldap", { method: "PUT", body: JSON.stringify(body) });
        if ($("ztna-ldap-bind-pw")) $("ztna-ldap-bind-pw").value = "";
        renderZtnaPanes(res.status);
        toast("Configuração ZTNA LDAP/AD salva!", "success");
      } catch (err) {
        toast(err.message || "Erro ao salvar configuração ZTNA LDAP.", "error");
      }
    });

    $("btn-ztna-ldap-test")?.addEventListener("click", async () => {
      const box = $("ztna-ldap-test-result");
      try {
        const res = await api("/api/ztna/ldap/test", {
          method: "POST",
          body: JSON.stringify({
            server_uri: ($("ztna-ldap-uri")?.value || "").trim() || null,
            base_dn: ($("ztna-ldap-base-dn")?.value || "").trim() || null,
            bind_dn: ($("ztna-ldap-bind-dn")?.value || "").trim() || null,
            user_filter: ($("ztna-ldap-user-filter")?.value || "").trim() || null,
            starttls: Boolean($("ztna-ldap-starttls")?.checked),
            verify_tls: Boolean($("ztna-ldap-verify-tls")?.checked),
            test_username: ($("ztna-ldap-test-user")?.value || "").trim(),
          }),
        });
        if (box) {
          box.classList.remove("hidden");
          box.innerHTML = `<div><strong>${res.ok ? "OK:" : "Falha:"}</strong> ${escapeHtml(res.message || "")}${res.sample_dn ? `<br/><code>${escapeHtml(res.sample_dn)}</code>` : ""}</div>`;
        }
        toast(res.message || "Teste LDAP concluído.", res.ok ? "success" : "error");
      } catch (err) {
        toast(err.message || "Erro no teste LDAP.", "error");
      }
    });

    $("sslbump-ca-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/ssl-bump/ca/generate", {
          method: "POST",
          body: JSON.stringify({
            common_name: ($("sslbump-ca-cn")?.value || "FW Internal Inspection CA").trim(),
            organization: ($("sslbump-ca-org")?.value || "FW Appliance").trim(),
            days: Number($("sslbump-ca-days")?.value || 3650),
            force: Boolean($("sslbump-ca-force")?.checked),
          }),
        });
        if ($("sslbump-ca-force")) $("sslbump-ca-force").checked = false;
        renderZtnaPanes(res.status);
        toast("CA interna gerada e ssl_db inicializado!", "success");
      } catch (err) {
        toast(err.message || "Falha ao gerar CA interna.", "error");
      }
    });

    $("sslbump-settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const bump_categories = ($("sslbump-bump-cats")?.value || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const bump_domains = ($("sslbump-bump-domains")?.value || "")
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        const splice_bypass_domains = ($("sslbump-bypass-domains")?.value || "")
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        const res = await api("/api/ssl-bump", {
          method: "PUT",
          body: JSON.stringify({
            enabled: Boolean($("sslbump-enabled")?.checked),
            ca_cn: ($("sslbump-ca-cn")?.value || "FW Internal Inspection CA").trim(),
            ca_org: ($("sslbump-ca-org")?.value || "FW Appliance").trim(),
            ca_days: Number($("sslbump-ca-days")?.value || 3650),
            bump_categories,
            bump_domains,
            splice_bypass_domains,
            sslproxy_cert_error_deny: Boolean($("sslbump-cert-error-deny")?.checked),
            ssl_db_mb: Number($("sslbump-db-mb")?.value || 16),
          }),
        });
        renderZtnaPanes(res.status);
        toast("Política SSL Bump seletiva salva!", "success");
      } catch (err) {
        toast(err.message || "Erro ao salvar política SSL Bump.", "error");
      }
    });
  }

  try {
    bindEvents();
    bindV3Events();
    bindV4Events();
    bindV5Events();
    bindV51Events();
    bindV7Events();
    bindXdpEvents();
    bindSoarEvents();
    bindNdpiEvents();
    bindZtnaEvents();
  } catch (err) {
    console.error("FW bindEvents error:", err);
  }
  checkAuth();
})();
