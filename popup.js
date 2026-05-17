(function () {
  "use strict";

  const api = typeof browser !== "undefined" ? browser : chrome;

  const elements = {
    pageDomain: document.getElementById("page-domain"),
    refresh: document.getElementById("refresh"),
    summary: document.getElementById("summary"),
    scoreCard: document.getElementById("score-card"),
    scoreValue: document.getElementById("score-value"),
    scoreLabel: document.getElementById("score-label"),
    scoreReasons: document.getElementById("score-reasons"),
    thirdParties: document.getElementById("third-parties"),
    cookies: document.getElementById("cookies"),
    storage: document.getElementById("storage"),
    fingerprinting: document.getElementById("fingerprinting"),
    cookieSyncing: document.getElementById("cookie-syncing"),
    hijacking: document.getElementById("hijacking"),
    technical: document.getElementById("technical")
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function metric(label, value) {
    return `<div class="metric"><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></div>`;
  }

  function shortenText(value, maxLength) {
    const text = String(value == null ? "" : value);
    if (text.length <= maxLength) {
      return text;
    }
    return `${text.slice(0, maxLength - 3)}...`;
  }

  function urlText(value, maxLength) {
    const fullText = String(value == null ? "" : value);
    return `<span class="url-text" title="${escapeHtml(fullText)}">${escapeHtml(shortenText(fullText, maxLength || 120))}</span>`;
  }

  function resourceTypeLabel(type) {
    const labels = {
      script: "script",
      image: "imagem",
      stylesheet: "CSS",
      xmlhttprequest: "XHR/fetch",
      sub_frame: "iframe",
      main_frame: "pagina",
      media: "midia",
      font: "fonte",
      outros: "outros"
    };
    return labels[type] || type || "outros";
  }

  function list(items, formatter, className) {
    if (!items || items.length === 0) {
      return '<p class="empty">Nenhum evento detectado.</p>';
    }

    return `<ul class="${className || "event-list"}">${items.map((item) => `<li>${formatter(item)}</li>`).join("")}</ul>`;
  }

  function scoreClass(value) {
    if (value >= 80) {
      return "score-good";
    }
    if (value >= 60) {
      return "score-moderate";
    }
    if (value >= 40) {
      return "score-attention";
    }
    return "score-risk";
  }

  async function getActiveTab() {
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    return tabs[0];
  }

  async function requestFreshStorage(tabId) {
    try {
      await api.tabs.sendMessage(tabId, { type: "collect_storage_now" });
    } catch (error) {
      // Content scripts are not available on internal browser pages.
    }
  }

  async function getReport(tabId) {
    return api.runtime.sendMessage({
      type: "get_tab_report",
      tabId
    });
  }

  function renderSummary(report) {
    elements.pageDomain.textContent = report.pageDomain || "Dominio nao identificado";
    elements.summary.innerHTML = [
      metric("Requisicoes monitoradas", report.totalRequests || 0),
      metric("Dominios de terceira parte", report.thirdPartyDomainCount || 0),
      metric("Scripts suspeitos", report.suspiciousScriptCount || 0),
      metric("Possivel cookie syncing", (report.cookieSyncing || []).length),
      metric("Possivel hijacking/hooking", report.hijackingCount || 0),
      metric("Navegacoes programaticas", report.navigationEventCount || 0)
    ].join("");
  }

  function renderScore(report) {
    const score = report.score || { value: 100, classification: "Boa privacidade", reasons: [] };
    elements.scoreValue.textContent = score.value;
    elements.scoreLabel.textContent = score.classification;
    elements.scoreCard.className = `score-card ${scoreClass(score.value)}`;
    elements.scoreReasons.innerHTML = score.reasons && score.reasons.length > 0
      ? score.reasons.map((reason) => `<li>${escapeHtml(reason.label)}: -${escapeHtml(reason.points)} pts</li>`).join("")
      : '<li>Nenhuma perda de pontos registrada.</li>';
  }

  function renderThirdParties(report) {
    const domains = Object.values(report.thirdPartyDomains || {})
      .sort((a, b) => b.count - a.count);
    const suspiciousScripts = (report.suspiciousScripts || []).slice(-10).reverse();
    const blocks = [];

    blocks.push(domains.length > 0
      ? `<p><strong>Dominios externos</strong></p>${list(domains, (domain) => {
        const types = Object.entries(domain.resourceTypes || {})
          .map(([type, count]) => `${escapeHtml(resourceTypeLabel(type))} (${escapeHtml(count)})`)
          .join(", ");
        return `<strong>${escapeHtml(domain.domain)}</strong> - ${escapeHtml(domain.count)} req. <span class="muted">${types}</span>`;
      }, "domain-list")}`
      : '<p class="empty">Nenhum dominio de terceira parte detectado.</p>');

    if (suspiciousScripts.length > 0) {
      blocks.push("<p><strong>Scripts externos suspeitos</strong></p>");
      blocks.push(list(suspiciousScripts, (script) => `<strong>${escapeHtml(script.domain)}</strong> - ${escapeHtml(script.reasons.join(", "))}${urlText(script.url)}`));
    }

    elements.thirdParties.innerHTML = blocks.join("");
  }

  function renderCookies(report) {
    const cookies = report.cookies || {};
    elements.cookies.innerHTML = [
      metric("Total", cookies.total || 0),
      metric("Primeira parte", cookies.firstParty || 0),
      metric("Terceira parte", cookies.thirdParty || 0),
      metric("Sessao", cookies.session || 0),
      metric("Persistentes", cookies.persistent || 0)
    ].join("");
  }

  function renderStorageArea(area) {
    const keys = (area.keys || [])
      .slice(0, 12)
      .map((key) => `<span class="pill">${escapeHtml(key.name)} (${escapeHtml(key.size)} B)</span>`)
      .join("");

    return `
    <div class="storage-row">
      <div class="metric">
        <strong>${escapeHtml(area.count || 0)}</strong>
        <span>${escapeHtml(area.type)} - ${escapeHtml(area.totalSize || 0)} B</span>
        <span class="meta-line">Dominio: ${escapeHtml(area.domain || "nao identificado")}</span>
      </div>
      <div class="pill-row">${keys || '<span class="empty">Sem chaves.</span>'}</div>
    </div>
      ${area.error ? `<p class="alert">${escapeHtml(area.error)}</p>` : ""}
    `;
  }

  function renderStorage(report) {
    const storage = report.storage || {};
    const indexedDB = storage.indexedDB || {};
    const dbNames = (indexedDB.databases || [])
      .map((database) => `<span class="pill">${escapeHtml(database.name)}</span>`)
      .join("");

    elements.storage.innerHTML = `
      <div class="storage-list">
        ${renderStorageArea(storage.localStorage || { type: "localStorage" })}
        ${renderStorageArea(storage.sessionStorage || { type: "sessionStorage" })}
      </div>
      <div class="metric">
        <strong>${escapeHtml(indexedDB.count || 0)}</strong>
        <span>IndexedDB - ${escapeHtml(indexedDB.message || "")}</span>
        <span class="meta-line">Dominio: ${escapeHtml(indexedDB.domain || "nao identificado")}</span>
      </div>
      <div class="pill-row">${dbNames || '<span class="empty">Nenhum banco listado.</span>'}</div>
    `;
  }

  function renderFingerprinting(report) {
    const fingerprinting = report.fingerprinting || {};
    const canvas = fingerprinting.canvas || [];
    const webgl = fingerprinting.webgl || [];
    const audio = fingerprinting.audio || [];
    const events = [...canvas, ...webgl, ...audio].slice(-12).reverse();

    elements.fingerprinting.innerHTML = [
      '<div class="metric-grid">',
      metric("Canvas", canvas.length),
      metric("WebGL", webgl.length),
      metric("AudioContext", audio.length),
      "</div>",
      list(events, (event) => `<strong>${escapeHtml(event.api)}</strong> <span class="muted">${escapeHtml(event.detail)}</span>`)
    ].join("");
  }

  function renderCookieSyncing(report) {
    const events = (report.cookieSyncing || []).slice(-10).reverse();
    elements.cookieSyncing.innerHTML = events.length > 0
      ? `<p class="alert">Possivel cookie syncing detectado.</p>${list(events, (event) => `<strong>${escapeHtml(event.domain)}</strong> - ${escapeHtml(event.terms.join(", "))}${urlText(event.url)}`)}`
      : '<p class="empty">Nenhum indicio de cookie syncing detectado.</p>';
  }

  function renderHijacking(report) {
    const suspiciousEvents = (report.hijacking || []).slice(-10).reverse();
    const navigationEvents = (report.navigationEvents || []).slice(-10).reverse();
    const redirectEvents = (report.suspiciousRedirects || []).slice(-10).reverse();

    const blocks = [];
    if (suspiciousEvents.length > 0 || redirectEvents.length > 0) {
      blocks.push('<p class="alert">Possivel hijacking/hooking detectado.</p>');
    }

    if (suspiciousEvents.length > 0) {
      blocks.push(list(suspiciousEvents, (event) => `<strong>${escapeHtml(event.api)}</strong>${urlText(event.detail, 100)}<span class="muted">${escapeHtml((event.reasons || []).join(", "))}</span>`));
    }

    if (redirectEvents.length > 0) {
      blocks.push(list(redirectEvents, (event) => `<strong>${escapeHtml(event.fromDomain)}</strong> -> <strong>${escapeHtml(event.toDomain)}</strong>`));
    }

    if (navigationEvents.length > 0) {
      blocks.push("<p><strong>Navegacoes programaticas observadas</strong></p>");
      blocks.push(list(navigationEvents, (event) => `<strong>${escapeHtml(event.api)}</strong>${urlText(event.detail, 100)}`));
    }

    elements.hijacking.innerHTML = blocks.length > 0
      ? blocks.join("")
      : '<p class="empty">Nenhum indicio de hijacking/hooking detectado.</p>';
  }

  function renderTechnical(report) {
    const resourceCounts = Object.entries(report.resourceCounts || {})
      .map(([type, count]) => `<span class="pill">${escapeHtml(resourceTypeLabel(type))}: ${escapeHtml(count)}</span>`)
      .join("");
    const supercookies = report.supercookies || {};

    elements.technical.innerHTML = `
      <div class="pill-row">${resourceCounts || '<span class="empty">Sem recursos registrados.</span>'}</div>
      <div class="metric-grid">
        ${metric("Possivel supercookie via ETag", supercookies.etagCount || 0)}
        ${metric("Possivel uso de HSTS associado a persistencia", supercookies.hstsCount || 0)}
      </div>
      <p class="muted">Atualizado em ${escapeHtml(report.updatedAt || report.startedAt || "")}</p>
    `;
  }

  function render(report) {
    renderSummary(report);
    renderScore(report);
    renderThirdParties(report);
    renderCookies(report);
    renderStorage(report);
    renderFingerprinting(report);
    renderCookieSyncing(report);
    renderHijacking(report);
    renderTechnical(report);
  }

  async function loadReport() {
    elements.refresh.disabled = true;
    try {
      const tab = await getActiveTab();
      if (!tab || !tab.id) {
        return;
      }

      await requestFreshStorage(tab.id);
      const report = await getReport(tab.id);
      render(report);
    } catch (error) {
      elements.summary.innerHTML = `<p class="alert">Falha ao carregar analise: ${escapeHtml(error.message)}</p>`;
    } finally {
      elements.refresh.disabled = false;
    }
  }

  elements.refresh.addEventListener("click", loadReport);
  document.addEventListener("DOMContentLoaded", loadReport);
}());
