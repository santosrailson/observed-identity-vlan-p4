(() => {
  "use strict";

  const body = document.body;
  const authRequired = body.dataset.authRequired === "true";
  const csrfToken = body.dataset.csrfToken || "";
  const state = { snapshot: null, selectedPort: null };
  const labChannel = typeof BroadcastChannel === "function" ? new BroadcastChannel("identity-vlan-lab") : null;
  const timeFormatter = new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short" });
  const syncTimeFormatter = new Intl.DateTimeFormat("pt-BR", { timeStyle: "short" });

  const byId = (id) => document.getElementById(id);
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[character]));

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : timeFormatter.format(date);
  }

  function showToast(message, tone = "success") {
    const region = byId("sim-toast-region");
    const toast = document.createElement("div");
    toast.className = `toast toast--${tone}`;
    toast.textContent = message;
    region.append(toast);
    window.setTimeout(() => toast.remove(), 5200);
  }

  function announceLabChange(operation) {
    labChannel?.postMessage({ type: "lab-state-changed", operation, occurred_at: new Date().toISOString() });
  }

  async function api(path, options = {}) {
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    if (options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    if (options.method && !["GET", "HEAD"].includes(options.method.toUpperCase()) && csrfToken) headers["X-CSRF-Token"] = csrfToken;
    const response = await fetch(path, { credentials: "same-origin", ...options, headers });
    const payload = await response.json().catch(() => ({}));
    if (response.status === 401 && authRequired) {
      window.location.assign("/login");
      throw new Error("Sessão expirada.");
    }
    if (!response.ok) throw new Error(payload.message || payload.detail || "A operação não pôde ser concluída.");
    return payload;
  }

  function connectionLabel(connection) {
    if (connection.kind === "lease") return `${connection.device_class} · VLAN ${connection.vlan}`;
    if (connection.kind === "blocked") return "bloqueio por possível clone";
    return "novo dispositivo · quarentena";
  }

  function renderPort(port) {
    const connection = port.connection;
    const occupied = port.state !== "free";
    const stateLabel = occupied ? connectionLabel(connection) : "porta livre";
    const detail = !occupied
      ? "Clique para conectar um dispositivo"
      : connection.kind === "lease"
        ? `${connection.source_mac}, VLAN ${connection.vlan}, lease ativa`
        : connection.kind === "blocked"
          ? "Bloqueio por possível clone; revisão humana necessária"
          : `${connection.source_mac}, aguardando aprovação`;
    return `<button class="switch-port switch-port--${escapeHtml(port.state)}" type="button" data-switch-port="${escapeHtml(port.port)}" aria-label="Porta ${escapeHtml(port.port)}: ${escapeHtml(stateLabel)}. ${escapeHtml(detail)}" title="p${escapeHtml(port.port)} · ${escapeHtml(stateLabel)}">
      <span class="switch-port-number">${String(port.port).padStart(2, "0")}</span>
      <span class="switch-port-jack" aria-hidden="true"><i></i></span>
      <span class="switch-port-led" aria-hidden="true"></span>
      <span class="sr-only">${escapeHtml(detail)}</span>
    </button>`;
  }

  function renderTrunks(trunks) {
    byId("trunk-list").innerHTML = trunks.map((trunk) => `<div class="trunk-port" title="${escapeHtml(trunk.label)}"><span class="trunk-port-number">${escapeHtml(trunk.port)}</span><span class="trunk-port-jack" aria-hidden="true"><i></i></span><span class="trunk-state" aria-label="trunk ativo"><i aria-hidden="true"></i>UP</span></div>`).join("");
  }

  function updateSelection(port) {
    const card = byId("sim-selection-card");
    const heading = card.querySelector("h2");
    const copy = card.querySelector("p:not(.eyebrow)");
    if (!port) {
      heading.textContent = "Nenhuma porta selecionada";
      copy.textContent = "Clique em uma porta do painel frontal para iniciar uma operação.";
      return;
    }
    if (port.state === "free") {
      heading.textContent = `Porta p${port.port} livre`;
      copy.textContent = "Selecione um ativo aprovado ou conecte um dispositivo novo para iniciar a classificação.";
      return;
    }
    const connection = port.connection;
    heading.textContent = `Porta p${port.port} ocupada`;
    if (connection.kind === "lease") copy.textContent = `${connection.device_class} autorizado na VLAN ${connection.vlan}.`;
    else if (connection.kind === "blocked") copy.textContent = "Tráfego bloqueado por possível clonagem; revise o evento na controladora.";
    else copy.textContent = "Dispositivo desconhecido mantido em quarentena até aprovação.";
  }

  function refreshProfileOptions(profiles) {
    const select = byId("sim-profile-select");
    const selected = select.value;
    select.innerHTML = `<option value="">Novo dispositivo / preencher manualmente</option>${profiles.map((profile) => {
      const active = profile.active_ports?.length ? ` · já conectado em p${profile.active_ports.join(", p")} (simular clone)` : "";
      return `<option value="${escapeHtml(profile.fingerprint_tag)}">${escapeHtml(profile.device_class)} · VLAN ${escapeHtml(profile.vlan)} · ${escapeHtml(profile.source_mac)}${escapeHtml(active)}</option>`;
    }).join("")}`;
    if (profiles.some((profile) => profile.fingerprint_tag === selected)) select.value = selected;
  }

  function renderSwitch(snapshot) {
    const summary = snapshot.summary || {};
    byId("switch-name").textContent = snapshot.switch?.name || "SW-P4-EDGE-01";
    const switchModel = byId("switch-model");
    if (switchModel) switchModel.textContent = snapshot.switch?.model || "Switch P4 virtual de acesso";
    byId("sim-free-count").textContent = String(summary.free_ports ?? 0);
    byId("sim-lease-count").textContent = String(summary.active_leases ?? 0);
    byId("sim-pending-count").textContent = String(summary.pending_approval ?? 0);
    byId("sim-blocked-count").textContent = String(summary.blocked_ports ?? 0);
    const syncLabel = byId("sim-sync-label");
    const syncTime = byId("sim-sync-time");
    if (syncLabel) syncLabel.textContent = "Sincronizado";
    if (syncTime) syncTime.textContent = `atualizado ${syncTimeFormatter.format(new Date())}`;
    byId("access-port-grid").innerHTML = (snapshot.ports || []).map(renderPort).join("");
    renderTrunks(snapshot.switch?.trunk_ports || []);
    refreshProfileOptions(snapshot.known_profiles || []);
    if (state.selectedPort !== null) {
      updateSelection((snapshot.ports || []).find((port) => port.port === state.selectedPort));
    }
  }

  async function loadSwitch({ quiet = false } = {}) {
    try {
      const snapshot = await api("/api/simulator/switch");
      state.snapshot = snapshot;
      renderSwitch(snapshot);
      if (!quiet) showToast("Switch virtual atualizado.");
    } catch (reason) {
      if (!quiet) showToast(reason instanceof Error ? reason.message : "Falha ao atualizar o switch.", "error");
    }
  }

  function openDialog(id) {
    const dialog = byId(id);
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }

  function closeDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
  }

  function openConnectDialog(port) {
    state.selectedPort = port.port;
    updateSelection(port);
    const form = byId("sim-connect-form");
    form.dataset.targetPort = String(port.port);
    byId("sim-connect-title").textContent = `Conectar à porta p${port.port}`;
    openDialog("sim-connect-dialog");
  }

  function openPortDialog(port) {
    state.selectedPort = port.port;
    updateSelection(port);
    const connection = port.connection;
    const validity = connection.retention === "link_down" ? "Enlace físico ativo" : `${connection.ttl_seconds} s`;
    const detail = connection.kind === "lease"
      ? `<dl><div><dt>Ativo</dt><dd>${escapeHtml(connection.device_class)}</dd></div><div><dt>MAC</dt><dd>${escapeHtml(connection.source_mac)}</dd></div><div><dt>VLAN</dt><dd>${escapeHtml(connection.vlan)}</dd></div><div><dt>Validade</dt><dd>${escapeHtml(validity)}</dd></div></dl>`
      : connection.kind === "blocked"
        ? `<dl><div><dt>Estado</dt><dd>Bloqueado por possível clone</dd></div><div><dt>Porta</dt><dd>p${escapeHtml(port.port)} em revisão</dd></div><div><dt>MACs envolvidos</dt><dd>${escapeHtml((connection.source_macs || []).join(", ") || "—")}</dd></div><div><dt>Detectado</dt><dd>${escapeHtml(formatDate(connection.detected_at_utc))}</dd></div></dl>`
      : `<dl><div><dt>Estado</dt><dd>Quarentena / aprovação pendente</dd></div><div><dt>MAC</dt><dd>${escapeHtml(connection.source_mac)}</dd></div><div><dt>Fabricante</dt><dd>${escapeHtml(connection.manufacturer)}</dd></div><div><dt>Visto em</dt><dd>${escapeHtml(formatDate(connection.first_observed_at_utc))}</dd></div></dl>`;
    byId("sim-port-title").textContent = `Operar conexão em p${port.port}`;
    byId("sim-port-detail").innerHTML = detail;
    const freePorts = (state.snapshot?.ports || []).filter((item) => item.state === "free");
    const target = byId("sim-move-target");
    target.innerHTML = freePorts.length
      ? freePorts.map((item) => `<option value="${escapeHtml(item.port)}">Porta p${escapeHtml(item.port)} · livre</option>`).join("")
      : `<option value="">Não há porta livre</option>`;
    const blocked = connection.kind === "blocked";
    byId("sim-move-button").disabled = blocked || freePorts.length === 0;
    byId("sim-disconnect-button").disabled = blocked;
    target.disabled = blocked || freePorts.length === 0;
    byId("sim-move-help").textContent = blocked
      ? "A controladora bloqueou a porta. Abra Eventos no painel principal, investigue e marque o bloqueio como revisado antes de operar."
      : "A movimentação sinaliza desconexão na porta atual antes de observar o ativo no destino.";
    openDialog("sim-port-dialog");
  }

  function openPort(portNumber) {
    const port = (state.snapshot?.ports || []).find((item) => item.port === portNumber);
    if (!port) return;
    if (port.state === "free") openConnectDialog(port);
    else openPortDialog(port);
  }

  function selectedProfile() {
    const tag = byId("sim-profile-select").value;
    return (state.snapshot?.known_profiles || []).find((profile) => profile.fingerprint_tag === tag) || null;
  }

  function applyProfile(profile) {
    if (!profile) return;
    byId("sim-source-mac").value = profile.source_mac;
    byId("sim-manufacturer").value = profile.manufacturer;
    byId("sim-dhcp-fingerprint").value = profile.dhcp_fingerprint;
    byId("sim-traffic-profile").value = profile.traffic_profile;
    if (profile.active_ports?.length) showToast(`Esse ativo já está em p${profile.active_ports.join(", p")}. Conectá-lo aqui simula um clone e causará bloqueio.`, "warning");
    else showToast(`Sinais de ${profile.device_class} carregados. A controladora usará a VLAN ${profile.vlan}.`, "success");
  }

  function randomMac() {
    const byte = () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0");
    return ["02", byte(), byte(), byte(), byte(), byte()].join(":");
  }

  function fillRandomDevice() {
    const templates = [
      { manufacturer: "lab-temperature-sensor", dhcp: "1,3,6,15,28,42,121", traffic: "periodic-sensor" },
      { manufacturer: "lab-office-printer", dhcp: "1,3,6,15,31,33,43,44", traffic: "periodic-printing" },
      { manufacturer: "lab-ip-camera", dhcp: "1,3,6,15,28,51,58", traffic: "video-uplink" },
      { manufacturer: "lab-managed-ap", dhcp: "1,3,6,15,42,43,60", traffic: "wireless-control" },
    ];
    const selected = templates[Math.floor(Math.random() * templates.length)];
    byId("sim-profile-select").value = "";
    byId("sim-source-mac").value = randomMac();
    byId("sim-manufacturer").value = selected.manufacturer;
    byId("sim-dhcp-fingerprint").value = selected.dhcp;
    byId("sim-traffic-profile").value = selected.traffic;
    showToast("Sinais de um novo dispositivo foram gerados. Ele entrará em quarentena até sua aprovação.", "warning");
  }

  function formPayload(form) {
    const payload = Object.fromEntries(new FormData(form).entries());
    for (const [key, value] of Object.entries(payload)) payload[key] = typeof value === "string" ? value.trim() : value;
    return payload;
  }

  async function handleConnect(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const port = Number(form.dataset.targetPort);
    if (!port) return;
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    try {
      const payload = { ...formPayload(form), port };
      const result = await api("/api/simulator/connect", { method: "POST", body: JSON.stringify(payload) });
      announceLabChange("connect");
      closeDialog(byId("sim-connect-dialog"));
      form.reset();
      if (result.access === "provisional") showToast(`p${port} é incomum para este dispositivo: ele alcança só os destinos essenciais até a liberação.`, "warning");
      else if (result.accepted) showToast(`Dispositivo reconhecido em p${port}: VLAN ${result.assigned_vlan}.`, "success");
      else if (result.pending_observation) showToast(`Novo dispositivo em p${port}: quarentena e aprovação pendente na controladora.`, "warning");
      else if (result.failure_reason === "clone_refused_by_port_history") showToast(`p${port} foi recusada como possível clone. A porta habitual do dispositivo continua ativa.`, "error");
      else showToast(`Conexão em p${port} foi contida: ${String(result.failure_reason || "recusada").replaceAll("_", " ")}.`, "error");
      await loadSwitch({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível conectar o dispositivo.", "error");
    } finally { submit.disabled = false; }
  }

  async function handleMove(event) {
    event.preventDefault();
    if (state.selectedPort === null) return;
    const targetPort = Number(byId("sim-move-target").value);
    if (!targetPort) return;
    const submit = byId("sim-move-button");
    submit.disabled = true;
    try {
      const result = await api("/api/simulator/move", { method: "POST", body: JSON.stringify({ source_port: state.selectedPort, target_port: targetPort }) });
      announceLabChange("move");
      closeDialog(byId("sim-port-dialog"));
      if (result.accepted) showToast(`Dispositivo movido de p${result.source_port} para p${result.target_port}; autorização vinculada ao novo enlace.`, "success");
      else showToast(`Dispositivo movido para p${result.target_port} e permanece em quarentena até aprovação.`, "warning");
      await loadSwitch({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível mover o dispositivo.", "error");
    } finally { submit.disabled = false; }
  }

  async function handleDisconnect() {
    if (state.selectedPort === null) return;
    if (!window.confirm(`Confirma a desconexão física da porta p${state.selectedPort}?`)) return;
    const button = byId("sim-disconnect-button");
    button.disabled = true;
    try {
      const result = await api(`/api/simulator/ports/${encodeURIComponent(state.selectedPort)}/disconnect`, { method: "POST", body: "{}" });
      announceLabChange("disconnect");
      closeDialog(byId("sim-port-dialog"));
      showToast(result.dismissed_pending_observation ? `Dispositivo pendente removido de p${state.selectedPort}.` : `Lease removida da porta p${state.selectedPort}.`, "warning");
      await loadSwitch({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível desconectar o dispositivo.", "error");
    } finally { button.disabled = false; }
  }

  function bindEvents() {
    document.addEventListener("click", (event) => {
      const portButton = event.target.closest("[data-switch-port]");
      if (portButton) openPort(Number(portButton.dataset.switchPort));
      const closeButton = event.target.closest("[data-close-sim-dialog]");
      if (closeButton) closeDialog(closeButton.closest("dialog"));
    });
    document.querySelectorAll("dialog").forEach((dialog) => dialog.addEventListener("click", (event) => { if (event.target === dialog) closeDialog(dialog); }));
    byId("sim-connect-form")?.addEventListener("submit", handleConnect);
    byId("sim-move-form")?.addEventListener("submit", handleMove);
    byId("sim-disconnect-button")?.addEventListener("click", handleDisconnect);
    byId("sim-profile-select")?.addEventListener("change", () => applyProfile(selectedProfile()));
    byId("sim-random-fill")?.addEventListener("click", fillRandomDevice);
    byId("sim-logout-button")?.addEventListener("click", async () => {
      try { await api("/api/session", { method: "DELETE", body: "{}" }); } finally { window.location.assign("/login"); }
    });
  }

  function listenToLabChannel() {
    labChannel?.addEventListener("message", (event) => {
      if (event.data?.type !== "lab-state-changed") return;
      loadSwitch({ quiet: true });
    });
  }

  bindEvents();
  listenToLabChannel();
  loadSwitch({ quiet: true });
  window.setInterval(() => { if (!document.hidden) loadSwitch({ quiet: true }); }, 5000);
})();
