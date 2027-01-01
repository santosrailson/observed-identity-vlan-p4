(() => {
  "use strict";

  const body = document.body;
  const authRequired = body.dataset.authRequired === "true";
  const csrfToken = body.dataset.csrfToken || "";
  const state = { dashboard: null, policy: null, activeView: "overview", inventoryQuery: "", inventoryStatus: "all", announcedPending: new Set() };
  const labChannel = typeof BroadcastChannel === "function" ? new BroadcastChannel("identity-vlan-lab") : null;

  const byId = (id) => document.getElementById(id);
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[character]));
  const emptyRow = (span, text) => `<tr><td colspan="${span}" class="table-placeholder">${escapeHtml(text)}</td></tr>`;
  const truncate = (value, length = 42) => {
    const text = String(value ?? "");
    return text.length > length ? `${text.slice(0, length - 1)}…` : text;
  };
  const timeFormatter = new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short" });

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : timeFormatter.format(date);
  }

  function leaseValidity(lease) {
    return lease.retention === "link_down" ? "enlace ativo" : `${lease.ttl_seconds} s`;
  }

  function leaseStateLabel(lease) {
    if (lease.state !== "active") return "Expirada";
    if (lease.access === "provisional") return "Provisória";
    return lease.retention === "link_down" ? "Ativa · enlace" : "Ativa";
  }

  function statusPill(status, label) {
    const normalized = ["approved", "suspended", "revoked"].includes(status) ? status : "suspended";
    return `<span class="status-pill status-pill--${normalized}">${escapeHtml(label || status)}</span>`;
  }

  function formatDuration(seconds) {
    const total = Math.round(Number(seconds) || 0);
    if (total < 60) return `${total} s`;
    if (total < 3600) return `${Math.floor(total / 60)} min`;
    return `${Math.floor(total / 3600)} h ${Math.floor((total % 3600) / 60)} min`;
  }

  function connectionEnd(connection) {
    const labels = {
      link_down: "queda do enlace",
      expiry: "expiração",
      revocation: "revogação",
      clone_refused: "recusada como clone",
      identity_collision: "colisão de identidade",
      controller_restart: "parada da controladora",
      replaced: "substituída",
    };
    return connection.end_reason ? labels[connection.end_reason] || connection.end_reason : "ativa";
  }

  function eventName(type) {
    const labels = {
      provisional_access: "Acesso provisório em porta incomum",
      access_released: "Acesso completo liberado",
      port_change: "Mudança de porta correlacionada",
      clone_refused: "Duplicidade decidida pelo histórico",
      identity_collision: "Colisão de identidade contida",
      identity_collision_resolved: "Bloqueio resolvido pelo operador",
    };
    return labels[type] || "Evento de identidade";
  }

  function eventDescription(event) {
    if (event.event_type === "provisional_access") {
      return `O dispositivo costuma usar a porta p${escapeHtml(event.habitual_port ?? "—")} e apareceu na p${escapeHtml(event.port ?? "—")}. Ele alcança só os destinos essenciais até a liberação.`;
    }
    if (event.event_type === "access_released") {
      const cause = event.decision === "operator_approval" ? "pelo operador" : "ao fim do período provisório";
      return `A porta p${escapeHtml(event.port ?? "—")} foi liberada ${cause}.`;
    }
    if (event.event_type === "port_change") {
      const previous = event.previous_connection || {};
      const next = event.new_connection || {};
      return `Ativo observado da porta ${escapeHtml(previous.port ?? "—")} para a porta ${escapeHtml(next.port ?? "—")}. A mobilidade continua sendo uma inferência, não prova criptográfica.`;
    }
    if (event.event_type === "clone_refused") {
      const times = event.connected_time_s || {};
      const place = (port) => `p${escapeHtml(port ?? "—")} (${escapeHtml(formatDuration(times[port]))} no histórico)`;
      if (event.decision === "oldest_port_restored") {
        return `O dispositivo apareceu na porta mais antiga ${place(event.kept_port)}, que recebeu só os destinos essenciais. A porta ${place(event.refused_port)} perdeu o acesso. Inspecione as duas e libere a correta.`;
      }
      return `A porta mais antiga ${place(event.kept_port)} ficou com o acesso. A porta ${place(event.refused_port)} foi recusada e deve ser inspecionada.`;
    }
    if (event.event_type === "identity_collision") {
      return `Portas ${escapeHtml((event.ports || []).join(", ") || "—")} permaneceram bloqueadas até revisão humana.`;
    }
    if (event.event_type === "identity_collision_resolved") {
      return "O lock foi removido. Uma nova observação é exigida antes de liberar tráfego novamente.";
    }
    return escapeHtml(truncate(event.operator_action || event.required_next_step || "Evento registrado pela controladora.", 145));
  }

  function pendingReason(reason) {
    const labels = {
      unknown_fingerprint_tag: "identidade ainda não aprovada",
      confidence_below_threshold: "confiança abaixo do limiar",
      fingerprint_below_threshold: "confiança abaixo do limiar",
      ambiguous_fingerprint: "mais de um ativo tem estes sinais",
      inventory_empty: "nenhum ativo cadastrado",
    };
    const normalized = String(reason || "unknown_device");
    return labels[normalized] || normalized.replaceAll("_", " ");
  }

  function renderPendingObservation(item) {
    const repeat = Number(item.repeat_count || 1);
    const repeated = repeat > 1 ? ` · ${repeat} observações` : "";
    return `<article class="pending-card">
      <div>
        <h4>Dispositivo desconhecido em <span class="port-pill">p${escapeHtml(item.port)}</span></h4>
        <p><span class="mac-cell">${escapeHtml(item.source_mac)}</span> · ${escapeHtml(pendingReason(item.reason))}${escapeHtml(repeated)}</p>
        <div class="pending-card-details" aria-label="Sinais observados">
          <span class="pending-signal">${escapeHtml(item.manufacturer)}</span>
          <span class="pending-signal">tráfego ${escapeHtml(item.traffic_profile)}</span>
          <span class="pending-signal">DHCP ${escapeHtml(truncate(item.dhcp_fingerprint, 34))}</span>
          <span class="pending-signal">visto ${escapeHtml(formatDate(item.last_observed_at_utc))}</span>
        </div>
        ${item.known_mac ? '<p><span class="badge badge--warning">Este MAC já é de um ativo cadastrado, com outros sinais. Confira o equipamento.</span></p>' : ""}
      </div>
      <button class="button button--primary" type="button" data-pending-approval-id="${escapeHtml(item.pending_observation_id)}">Avaliar e aprovar</button>
    </article>`;
  }

  // O número no título da aba e o aviso na tela mostram um dispositivo novo
  // mesmo quando o operador está em outra seção.
  function announcePending(pending) {
    const title = document.title.replace(/^\(\d+\) /, "");
    document.title = pending.length ? `(${pending.length}) ${title}` : title;
    const ids = pending.map((item) => item.pending_observation_id);
    const fresh = pending.filter((item) => !state.announcedPending.has(item.pending_observation_id));
    state.announcedPending = new Set(ids);
    if (fresh.length === 1) showToast(`Dispositivo desconhecido em p${fresh[0].port}: ${fresh[0].source_mac}. Aguardando sua aprovação.`, "warning");
    else if (fresh.length > 1) showToast(`${fresh.length} dispositivos desconhecidos aguardam sua aprovação.`, "warning");
  }

  function showToast(message, tone = "success") {
    const region = byId("toast-region");
    if (!region) return;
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

  function updateRuntime(runtime) {
    const dot = byId("runtime-dot");
    const label = byId("runtime-label");
    const reachable = runtime.connection === "reachable";
    dot?.classList.toggle("is-reachable", reachable);
    dot?.classList.toggle("is-unavailable", !reachable);
    if (label) label.textContent = reachable ? "P4Runtime alcançável" : "Plano P4 preparado";
  }

  function renderOverview(data) {
    const stats = data.stats || {};
    const pending = data.pending_observations || [];
    const simulatorSummary = data.simulator?.summary || {};
    byId("metric-approved").textContent = String(stats.approved_assets ?? 0);
    byId("metric-approved-detail").textContent = `${stats.total_assets ?? 0} registro(s) no inventário`;
    byId("metric-leases").textContent = String(stats.active_leases ?? 0);
    byId("metric-conflicts").textContent = String(stats.blocked_conflicts ?? 0);
    byId("metric-quarantine").textContent = `VLAN ${stats.quarantine_vlan ?? 999}`;
    byId("bridge-free-count").textContent = String(simulatorSummary.free_ports ?? 0);
    byId("bridge-lease-count").textContent = String(simulatorSummary.active_leases ?? 0);
    byId("bridge-pending-count").textContent = String(simulatorSummary.pending_approval ?? 0);
    byId("bridge-blocked-count").textContent = String(simulatorSummary.blocked_ports ?? 0);
    const attentionCount = Number(stats.blocked_conflicts ?? 0) + Number(stats.pending_approval ?? 0);
    byId("nav-conflict-count").textContent = String(attentionCount);
    byId("nav-conflict-count").hidden = attentionCount === 0;
    updateRuntime(data.p4runtime || {});

    const pendingPanel = byId("pending-panel");
    const pendingTarget = byId("pending-list");
    byId("pending-count").textContent = String(pending.length);
    pendingPanel.hidden = pending.length === 0;
    pendingTarget.innerHTML = pending.map(renderPendingObservation).join("");
    announcePending(pending);

    const overviewLeases = byId("overview-leases");
    const leases = data.leases || [];
    overviewLeases.innerHTML = leases.length ? leases.slice(0, 5).map((lease) => `
      <tr>
        <td><span class="port-pill">p${escapeHtml(lease.port)}</span></td>
        <td class="mac-cell">${escapeHtml(lease.source_mac)}</td>
        <td><span class="vlan-pill">${escapeHtml(lease.vlan)}</span></td>
        <td>${escapeHtml(formatDate(lease.connected_at_utc))}</td>
        <td><span class="ttl-pill">${escapeHtml(leaseValidity(lease))}</span></td>
      </tr>`).join("") : emptyRow(5, "Nenhuma lease ativa. Registre uma observação aprovada para iniciar o fast path.");

    const events = data.history || [];
    const eventTarget = byId("overview-events");
    eventTarget.innerHTML = events.length ? events.slice(0, 4).map(renderEvent).join("") : `<p class="empty-copy">Nenhum evento relevante. Conexões normais não são armazenadas aqui.</p>`;
    byId("onboarding-panel").hidden = (data.profiles || []).length !== 0;
  }

  function renderInventory() {
    const rows = (state.dashboard?.profiles || []).filter((profile) => {
      const haystack = [profile.device_class, profile.source_mac, profile.vlan, profile.fingerprint_tag_short].join(" ").toLowerCase();
      const searchMatches = haystack.includes(state.inventoryQuery.toLowerCase());
      const statusMatches = state.inventoryStatus === "all" || profile.status === state.inventoryStatus;
      return searchMatches && statusMatches;
    });
    byId("inventory-summary").textContent = `${rows.length} ativo${rows.length === 1 ? "" : "s"}`;
    const target = byId("inventory-table");
    target.innerHTML = rows.length ? rows.map((profile) => {
      const actions = profile.status === "approved"
        ? `<button class="row-action" type="button" data-status-action="suspended" data-tag="${escapeHtml(profile.fingerprint_tag)}">Suspender</button><button class="row-action" type="button" data-status-action="revoked" data-tag="${escapeHtml(profile.fingerprint_tag)}">Revogar</button>`
        : `<button class="row-action" type="button" data-status-action="approved" data-tag="${escapeHtml(profile.fingerprint_tag)}">Reaprovar</button>`;
      return `<tr>
        <td><strong>${escapeHtml(profile.device_class)}</strong><br><span class="tag-cell" title="${escapeHtml(profile.fingerprint_tag)}">${escapeHtml(profile.fingerprint_tag_short)}</span></td>
        <td class="mac-cell">${escapeHtml(profile.source_mac)}</td>
        <td><span class="vlan-pill">${escapeHtml(profile.vlan)}</span></td>
        <td>${statusPill(profile.status, profile.status_label)}</td>
        <td>${profile.active_ports?.length ? profile.active_ports.map((port) => `<span class="port-pill">p${escapeHtml(port)}</span>`).join(" ") : "—"}</td>
        <td>${escapeHtml(formatDate(profile.updated_at_utc))}</td>
        <td><div class="row-actions">${actions}</div></td>
      </tr>`;
    }).join("") : emptyRow(7, "Nenhum ativo corresponde ao filtro atual.");
  }

  function renderLeases(data) {
    const leases = data.leases || [];
    const target = byId("leases-table");
    target.innerHTML = leases.length ? leases.map((lease) => `<tr>
      <td><span class="port-pill">p${escapeHtml(lease.port)}</span></td>
      <td class="mac-cell">${escapeHtml(lease.source_mac)}</td>
      <td><span class="vlan-pill">${escapeHtml(lease.vlan)}</span></td>
      <td><span class="tag-cell" title="${escapeHtml(lease.fingerprint_tag)}">${escapeHtml(lease.fingerprint_tag_short)}</span></td>
      <td>${escapeHtml(formatDate(lease.connected_at_utc))}</td>
      <td><span class="ttl-pill">${escapeHtml(leaseValidity(lease))}</span></td>
      <td>${lease.access === "provisional" ? `<span class="status-pill status-pill--suspended">${escapeHtml(leaseStateLabel(lease))}</span> <button class="row-action" type="button" data-approve-port="${escapeHtml(lease.fingerprint_tag)}">Liberar acesso</button>` : lease.state === "active" ? `<span class="status-pill status-pill--approved">${escapeHtml(leaseStateLabel(lease))}</span>${lease.yields_to ? ` <button class="row-action" type="button" title="Liberada por prazo. Enquanto não for confirmada, a porta p${escapeHtml(lease.yields_to)}, mais antiga, prevalece em uma duplicidade." data-approve-port="${escapeHtml(lease.fingerprint_tag)}">Confirmar porta</button>` : ""}` : `<span class="status-pill status-pill--suspended">${escapeHtml(leaseStateLabel(lease))}</span>`}</td>
    </tr>`).join("") : emptyRow(7, "Nenhuma lease ativa no fast path.");
  }

  function renderEvent(event) {
    const high = event.severity === "high";
    return `<article class="event-item ${high ? "event-item--high" : "event-item--info"}">
      <h4>${escapeHtml(eventName(event.event_type))}</h4>
      <p>${eventDescription(event)}</p>
      <time>${escapeHtml(formatDate(event.recorded_at_utc || event.detected_at_utc))}</time>
    </article>`;
  }

  function renderEvents(data) {
    const conflicts = data.conflicts || [];
    byId("conflict-count").textContent = String(conflicts.length);
    const conflictTarget = byId("conflict-list");
    conflictTarget.innerHTML = conflicts.length ? conflicts.map((conflict) => {
      const oldest = conflict.evidence?.oldest_active_connection || {};
      return `<article class="conflict-card">
        <div class="conflict-card-header"><h4>${escapeHtml(conflict.conflict_type?.replaceAll("_", " ") || "Colisão detectada")}</h4><span class="badge badge--danger">bloqueado</span></div>
        <p>Portas envolvidas: <strong>${escapeHtml((conflict.ports || []).map((port) => `p${port}`).join(", ") || "—")}</strong>. Remova a causa antes de liberar nova observação.</p>
        <dl><div><dt>Mais antigo</dt><dd>p${escapeHtml(oldest.port ?? "—")}</dd></div><div><dt>Detectado</dt><dd>${escapeHtml(formatDate(conflict.detected_at_utc))}</dd></div></dl>
        <button class="button button--secondary" type="button" data-resolve-conflict="${escapeHtml(conflict.conflict_id)}">Marcar como revisado</button>
      </article>`;
    }).join("") : `<p class="empty-copy">Nenhum bloqueio pendente. A controladora está livre para novas observações.</p>`;
    if (data.connections) {
      byId("connections-table").innerHTML = data.connections.length ? data.connections.map((item) => `<tr>
        <td><code>${escapeHtml(item.fingerprint_tag_short)}</code></td><td><span class="port-pill">p${escapeHtml(item.port)}</span></td>
        <td>${escapeHtml(formatDate(item.connected_at_utc))}</td><td>${item.disconnected_at_utc ? escapeHtml(formatDate(item.disconnected_at_utc)) : "—"}</td>
        <td>${item.duration_ns === null ? "—" : escapeHtml(formatDuration(item.duration_ns / 1e9))}</td><td>${escapeHtml(connectionEnd(item))}</td>
      </tr>`).join("") : emptyRow(6, "Nenhuma conexão registrada.");
    }
    const history = data.history || [];
    byId("events-history").innerHTML = history.length ? history.map(renderEvent).join("") : `<p class="empty-copy">Nenhum evento de identidade registrado.</p>`;
  }

  function renderPolicy(policy) {
    state.policy = policy;
    const runtime = policy.p4runtime || {};
    byId("policy-runtime-label").textContent = runtime.label || "P4Runtime não configurado";
    byId("policy-runtime-detail").textContent = runtime.detail || "—";
    byId("policy-runtime-address").textContent = runtime.address || "—";
    byId("policy-runtime-pipeline").textContent = runtime.compiled_pipeline ? "compilado" : "pendente";
    const tableTarget = byId("policy-tables");
    tableTarget.innerHTML = (policy.tables || []).map((table) => `<article class="policy-table-card">
      <h3>${escapeHtml(table.name)}</h3>
      <p>${escapeHtml(table.purpose)}</p>
      <dl><dt>Match</dt><dd>${escapeHtml(table.match)}</dd><dt>Ação</dt><dd>${escapeHtml(table.action)}</dd><dt>Padrão</dt><dd>${escapeHtml(table.default)}</dd></dl>
    </article>`).join("") || `<p class="empty-copy">Política P4 indisponível.</p>`;
    const leases = policy.active_leases || [];
    byId("policy-leases").innerHTML = leases.length ? leases.map((lease) => `<tr><td><span class="port-pill">p${escapeHtml(lease.port)}</span></td><td class="mac-cell">${escapeHtml(lease.source_mac)}</td><td><code>authorize_access_vlan</code></td><td><span class="vlan-pill">${escapeHtml(lease.vlan)}</span></td></tr>`).join("") : emptyRow(4, "Nenhuma entrada de lease planejada para a tabela P4.");
  }

  async function loadDashboard({ quiet = false } = {}) {
    try {
      const data = await api("/api/dashboard");
      state.dashboard = data;
      renderOverview(data);
      renderInventory();
      renderLeases(data);
      renderEvents({ conflicts: data.conflicts, history: data.history });
      if (!quiet) showToast("Painel atualizado.", "success");
    } catch (reason) {
      if (!quiet) showToast(reason instanceof Error ? reason.message : "Falha ao atualizar o painel.", "error");
    }
  }

  async function loadEvents({ quiet = false } = {}) {
    try {
      const data = await api("/api/events");
      renderEvents(data);
      if (state.dashboard) {
        state.dashboard.conflicts = data.conflicts;
        state.dashboard.history = data.history.slice(0, 8);
      }
      if (!quiet) showToast("Eventos atualizados.", "success");
    } catch (reason) {
      if (!quiet) showToast(reason instanceof Error ? reason.message : "Falha ao atualizar eventos.", "error");
    }
  }

  async function loadPolicy({ quiet = false } = {}) {
    try {
      const policy = await api("/api/p4-policy");
      renderPolicy(policy);
      updateRuntime(policy.p4runtime || {});
      if (!quiet) showToast("Estado P4Runtime verificado.", "success");
    } catch (reason) {
      if (!quiet) showToast(reason instanceof Error ? reason.message : "Falha ao verificar o plano P4.", "error");
    }
  }

  function activateView(name) {
    const title = { overview: "Visão geral", inventory: "Inventário", leases: "Leases ativas", events: "Eventos", policy: "Plano P4" }[name] || "Visão geral";
    state.activeView = name;
    document.querySelectorAll("[data-view]").forEach((view) => {
      const visible = view.dataset.view === name;
      view.hidden = !visible;
      view.classList.toggle("is-visible", visible);
    });
    document.querySelectorAll("[data-view-target]").forEach((item) => {
      const active = item.dataset.viewTarget === name;
      item.classList.toggle("is-active", active && item.classList.contains("nav-item"));
      if (item.classList.contains("nav-item")) item.setAttribute("aria-current", active ? "page" : "false");
    });
    byId("view-title").textContent = title;
    byId("view-eyebrow").textContent = name === "policy" ? "ENFORCEMENT NO DATAPATH" : name === "events" ? "SEGURANÇA E AUDITORIA" : "PAINEL OPERACIONAL";
    byId("sidebar")?.classList.remove("is-open");
    byId("menu-toggle")?.setAttribute("aria-expanded", "false");
    document.body.classList.remove("no-scroll");
    window.history.replaceState({}, "", name === "overview" ? "/" : `/?view=${encodeURIComponent(name)}`);
    if (name === "policy" && !state.policy) loadPolicy({ quiet: true });
    if (name === "events") loadEvents({ quiet: true });
  }

  function listenToLabChannel() {
    labChannel?.addEventListener("message", (event) => {
      if (event.data?.type !== "lab-state-changed") return;
      loadDashboard({ quiet: true });
      if (state.activeView === "policy") loadPolicy({ quiet: true });
      showToast("O switch virtual atualizou o estado da controladora.", "success");
    });
  }

  function openDialog(id) {
    const dialog = byId(id);
    if (!dialog) return;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }

  function closeDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
  }

  function openPendingApproval(button) {
    const pendingId = button.dataset.pendingApprovalId;
    const pending = (state.dashboard?.pending_observations || []).find((item) => item.pending_observation_id === pendingId);
    if (!pending) {
      showToast("A observação já não está pendente. Atualize o painel.", "warning");
      return;
    }
    const form = byId("pending-approval-form");
    const evidence = byId("pending-approval-evidence");
    form.dataset.pendingObservationId = pending.pending_observation_id;
    evidence.innerHTML = [
      ["Porta observada", `p${pending.port}`],
      ["MAC", pending.source_mac],
      ["Fabricante / OUI", pending.manufacturer],
      ["Perfil de tráfego", pending.traffic_profile],
      ["Fingerprint DHCP", pending.dhcp_fingerprint],
      ["Primeira detecção", formatDate(pending.first_observed_at_utc)],
    ].map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join("");
    openDialog("pending-approval-dialog");
  }

  function formPayload(form) {
    const value = Object.fromEntries(new FormData(form).entries());
    for (const [key, field] of Object.entries(value)) value[key] = typeof field === "string" ? field.trim() : field;
    return value;
  }

  async function handleEnrollment(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    try {
      const payload = formPayload(form);
      payload.vlan = Number(payload.vlan);
      const result = await api("/api/inventory", { method: "POST", body: JSON.stringify(payload) });
      announceLabChange("enroll");
      closeDialog(byId("enrollment-dialog"));
      form.reset();
      showToast(`Ativo aprovado para VLAN ${result.vlan}.`, "success");
      await loadDashboard({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Cadastro não concluído.", "error");
    } finally { submit.disabled = false; }
  }

  async function handleObservation(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    try {
      const payload = formPayload(form);
      payload.port = Number(payload.port);
      const result = await api("/api/observations", { method: "POST", body: JSON.stringify(payload) });
      announceLabChange("observe");
      closeDialog(byId("observation-dialog"));
      if (result.accepted) showToast(`Conexão aceita: porta p${payload.port} direcionada à VLAN ${result.assigned_vlan}.`, "success");
      else if (result.pending_observation) showToast("Dispositivo mantido em quarentena. Escolha a classe e a VLAN no cartão de aprovação.", "warning");
      else showToast(`Conexão contida: ${String(result.failure_reason || "classificação recusada").replaceAll("_", " ")}.`, result.action === "quarantine" ? "warning" : "error");
      await loadDashboard({ quiet: true });
      if (state.policy) await loadPolicy({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Observação não processada.", "error");
    } finally { submit.disabled = false; }
  }

  async function handlePendingApproval(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const pendingId = form.dataset.pendingObservationId;
    if (!pendingId) {
      showToast("Selecione uma observação pendente antes de aprovar.", "warning");
      return;
    }
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    try {
      const payload = formPayload(form);
      payload.vlan = Number(payload.vlan);
      const result = await api(`/api/pending-observations/${encodeURIComponent(pendingId)}/approve`, { method: "POST", body: JSON.stringify(payload) });
      announceLabChange("approve");
      closeDialog(byId("pending-approval-dialog"));
      form.reset();
      delete form.dataset.pendingObservationId;
      showToast(`Dispositivo aprovado: porta p${result.port} direcionada à VLAN ${result.assigned_vlan}.`, "success");
      await loadDashboard({ quiet: true });
      if (state.policy) await loadPolicy({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível aprovar o dispositivo.", "error");
    } finally { submit.disabled = false; }
  }

  async function handleLinkDown(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    try {
      const payload = formPayload(form);
      const result = await api("/api/link-down", { method: "POST", body: JSON.stringify({ port: Number(payload.port) }) });
      announceLabChange("link-down");
      closeDialog(byId("link-down-dialog"));
      form.reset();
      showToast(result.removed_leases ? `${result.removed_leases} lease(s) revogada(s) na porta p${result.port}.` : `Nenhuma lease ativa encontrada na porta p${result.port}.`, result.removed_leases ? "warning" : "success");
      await loadDashboard({ quiet: true });
      if (state.policy) await loadPolicy({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível registrar link-down.", "error");
    } finally { submit.disabled = false; }
  }

  async function changeProfileStatus(button) {
    const tag = button.dataset.tag;
    const status = button.dataset.statusAction;
    if (!tag || !status) return;
    const labels = { approved: "reaprovar", suspended: "suspender", revoked: "revogar" };
    if (!window.confirm(`Confirma ${labels[status]} este ativo? Leases ativas poderão ser removidas.`)) return;
    button.disabled = true;
    try {
      const result = await api(`/api/inventory/${encodeURIComponent(tag)}`, { method: "PATCH", body: JSON.stringify({ status }) });
      announceLabChange("inventory-status");
      const removed = result.enforcement?.removed_leases || 0;
      showToast(`${result.status_label}. ${removed ? `${removed} lease(s) removida(s).` : ""}`.trim(), status === "approved" ? "success" : "warning");
      await loadDashboard({ quiet: true });
      if (state.policy) await loadPolicy({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível alterar o status.", "error");
    } finally { button.disabled = false; }
  }

  async function approvePort(button) {
    const tag = button.dataset.approvePort;
    if (!tag || !window.confirm("Confirma que o dispositivo mudou mesmo de porta? O histórico nas portas anteriores deixa de contar.")) return;
    button.disabled = true;
    try {
      const result = await api(`/api/leases/${encodeURIComponent(tag)}/approve`, { method: "POST", body: "{}" });
      announceLabChange("approve-port");
      showToast(`Acesso completo liberado na porta p${result.port}.`, "success");
      await loadDashboard({ quiet: true });
      renderLeases(state.dashboard || {});
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível liberar o acesso.", "error");
    } finally { button.disabled = false; }
  }

  async function resolveConflict(button) {
    const conflictId = button.dataset.resolveConflict;
    if (!conflictId || !window.confirm("Confirma que o bloqueio foi revisado? Uma nova observação ainda será exigida para liberar tráfego.")) return;
    button.disabled = true;
    try {
      await api(`/api/conflicts/${encodeURIComponent(conflictId)}/resolve`, { method: "POST", body: "{}" });
      announceLabChange("resolve-conflict");
      showToast("Bloqueio marcado como revisado. Colete uma nova observação antes de permitir o ativo.", "success");
      await loadDashboard({ quiet: true });
      await loadEvents({ quiet: true });
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : "Não foi possível resolver o bloqueio.", "error");
    } finally { button.disabled = false; }
  }

  function bindEvents() {
    document.querySelectorAll("[data-view-target]").forEach((button) => button.addEventListener("click", () => activateView(button.dataset.viewTarget)));
    document.querySelectorAll("[data-open-dialog]").forEach((button) => button.addEventListener("click", () => openDialog(button.dataset.openDialog)));
    document.querySelectorAll("[data-close-dialog]").forEach((button) => button.addEventListener("click", () => closeDialog(button.closest("dialog"))));
    document.querySelectorAll("dialog").forEach((dialog) => dialog.addEventListener("click", (event) => { if (event.target === dialog) closeDialog(dialog); }));
    byId("enrollment-form")?.addEventListener("submit", handleEnrollment);
    byId("observation-form")?.addEventListener("submit", handleObservation);
    byId("pending-approval-form")?.addEventListener("submit", handlePendingApproval);
    byId("link-down-form")?.addEventListener("submit", handleLinkDown);
    byId("refresh-button")?.addEventListener("click", () => loadDashboard());
    byId("events-refresh")?.addEventListener("click", () => loadEvents());
    byId("policy-refresh")?.addEventListener("click", () => loadPolicy());
    byId("inventory-search")?.addEventListener("input", (event) => { state.inventoryQuery = event.target.value; renderInventory(); });
    byId("inventory-status-filter")?.addEventListener("change", (event) => { state.inventoryStatus = event.target.value; renderInventory(); });
    document.addEventListener("click", (event) => {
      const statusButton = event.target.closest("[data-status-action]");
      if (statusButton) changeProfileStatus(statusButton);
      const approveButton = event.target.closest("[data-approve-port]");
      if (approveButton) approvePort(approveButton);
      const conflictButton = event.target.closest("[data-resolve-conflict]");
      if (conflictButton) resolveConflict(conflictButton);
      const pendingButton = event.target.closest("[data-pending-approval-id]");
      if (pendingButton) openPendingApproval(pendingButton);
    });
    const sidebar = byId("sidebar");
    const menuToggle = byId("menu-toggle");
    const setSidebarOpen = (open) => {
      sidebar?.classList.toggle("is-open", open);
      menuToggle?.setAttribute("aria-expanded", String(open));
      document.body.classList.toggle("no-scroll", open);
    };
    menuToggle?.addEventListener("click", () => setSidebarOpen(!sidebar.classList.contains("is-open")));
    sidebar?.addEventListener("click", (event) => { if (event.target === sidebar) setSidebarOpen(false); });
    document.addEventListener("keydown", (event) => { if (event.key === "Escape" && sidebar?.classList.contains("is-open")) setSidebarOpen(false); });
    byId("logout-button")?.addEventListener("click", async () => {
      try { await api("/api/session", { method: "DELETE", body: "{}" }); } finally { window.location.assign("/login"); }
    });
  }

  bindEvents();
  listenToLabChannel();
  const requestedView = new URLSearchParams(window.location.search).get("view") || window.location.hash.slice(1);
  if (["overview", "inventory", "leases", "events", "policy"].includes(requestedView)) activateView(requestedView);
  loadDashboard({ quiet: true });
  window.setInterval(() => {
    // Com o switch ligado, a consulta continua em segundo plano para que o
    // aviso de um dispositivo novo apareça no título da aba.
    if (!document.hidden || state.dashboard?.connected) {
      loadDashboard({ quiet: true });
      if (state.activeView === "policy") loadPolicy({ quiet: true });
    }
  }, document.body.dataset.connected === "true" ? 5000 : 15000);
})();
