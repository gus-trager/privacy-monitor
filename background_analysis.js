(function () {
  "use strict";

  const api = typeof browser !== "undefined" ? browser : chrome;
  const tabState = new Map();

  const RESOURCE_TYPES = [
    "script",
    "image",
    "stylesheet",
    "xmlhttprequest",
    "sub_frame",
    "main_frame",
    "media",
    "font"
  ];

  const SUSPICIOUS_SCRIPT_TERMS = [
    "hook",
    "beef",
    "redirect",
    "tracker",
    "analytics",
    "pixel",
    "collect",
    "ads",
    "adservice",
    "doubleclick",
    "fingerprint",
    "sync"
  ];

  const COOKIE_SYNC_TERMS = [
    "uid",
    "user_id",
    "userid",
    "id",
    "cid",
    "sync",
    "partner",
    "match",
    "redirect",
    "gdpr",
    "consent"
  ];

  const COOKIE_SYNC_PATH_TERMS = [
    "sync",
    "partner",
    "match",
    "redirect",
    "gdpr",
    "consent"
  ];

  const SUSPICIOUS_NAVIGATION_TERMS = [
    "hook",
    "beef",
    "phish",
    "malware",
    "redirect",
    "token=",
    "session=",
    "javascript:",
    "data:"
  ];

  const COMMON_SECOND_LEVEL_DOMAINS = new Set([
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "edu.br",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.jp"
  ]);

  function now() {
    return new Date().toISOString();
  }

  function safeUrl(value) {
    try {
      return new URL(value);
    } catch (error) {
      return null;
    }
  }

  function normalizeHost(hostname) {
    return String(hostname || "")
      .toLowerCase()
      .replace(/^\.+|\.+$/g, "");
  }

  function getRegistrableDomain(hostname) {
    const host = normalizeHost(hostname);
    const parts = host.split(".").filter(Boolean);
    if (parts.length <= 2) {
      return host;
    }

    const lastTwo = parts.slice(-2).join(".");
    if (COMMON_SECOND_LEVEL_DOMAINS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }

    return lastTwo;
  }

  function sameSiteDomain(firstHost, secondHost) {
    if (!firstHost || !secondHost) {
      return false;
    }

    return getRegistrableDomain(firstHost) === getRegistrableDomain(secondHost);
  }

  function createInitialState(tabId, pageUrl) {
    const parsedUrl = safeUrl(pageUrl);
    const pageDomain = parsedUrl ? normalizeHost(parsedUrl.hostname) : "";

    return {
      tabId,
      pageUrl: pageUrl || "",
      pageDomain,
      startedAt: now(),
      updatedAt: now(),
      requests: [],
      totalRequests: 0,
      resourceCounts: {},
      thirdPartyDomains: {},
      thirdPartyScriptCount: 0,
      suspiciousScripts: [],
      redirects: [],
      responseHeaders: {
        etag: [],
        hsts: []
      },
      cookies: {
        total: 0,
        firstParty: 0,
        thirdParty: 0,
        session: 0,
        persistent: 0,
        items: [],
        error: ""
      },
      storage: {
        localStorage: emptyStorageArea("localStorage"),
        sessionStorage: emptyStorageArea("sessionStorage"),
        indexedDB: {
          supported: false,
          count: 0,
          databases: [],
          message: "Aguardando analise da pagina.",
          domain: pageDomain
        }
      },
      fingerprinting: {
        canvas: [],
        webgl: [],
        audio: []
      },
      cookieSyncing: [],
      navigationEvents: [],
      hijacking: [],
      score: {
        value: 100,
        classification: "Boa privacidade",
        reasons: []
      }
    };
  }

  function emptyStorageArea(name) {
    return {
      type: name,
      used: false,
      count: 0,
      keys: [],
      totalSize: 0,
      domain: "",
      error: ""
    };
  }

  function getOrCreateTabState(tabId, pageUrl) {
    if (!tabState.has(tabId)) {
      tabState.set(tabId, createInitialState(tabId, pageUrl));
    }

    const state = tabState.get(tabId);
    if (pageUrl && !state.pageUrl) {
      const parsedUrl = safeUrl(pageUrl);
      state.pageUrl = pageUrl;
      state.pageDomain = parsedUrl ? normalizeHost(parsedUrl.hostname) : state.pageDomain;
    }

    return state;
  }

  function resetTabState(tabId, pageUrl) {
    const state = createInitialState(tabId, pageUrl);
    tabState.set(tabId, state);
    return state;
  }

  function getPageUrlFromRequest(details) {
    return details.documentUrl || details.originUrl || details.initiator || details.url || "";
  }

  function isThirdParty(pageDomain, targetDomain) {
    return Boolean(pageDomain && targetDomain && !sameSiteDomain(pageDomain, targetDomain));
  }

  function incrementResourceCount(state, resourceType) {
    const type = RESOURCE_TYPES.includes(resourceType) ? resourceType : "outros";
    state.resourceCounts[type] = (state.resourceCounts[type] || 0) + 1;
    return type;
  }

  function rememberThirdPartyDomain(state, targetDomain, resourceType, url) {
    if (!state.thirdPartyDomains[targetDomain]) {
      state.thirdPartyDomains[targetDomain] = {
        domain: targetDomain,
        count: 0,
        resourceTypes: {},
        sampleUrls: []
      };
    }

    const entry = state.thirdPartyDomains[targetDomain];
    entry.count += 1;
    entry.resourceTypes[resourceType] = (entry.resourceTypes[resourceType] || 0) + 1;
    if (entry.sampleUrls.length < 3) {
      entry.sampleUrls.push(url);
    }
  }

  function getUrlAnalysis(url) {
    const parsedUrl = safeUrl(url);
    if (!parsedUrl) {
      return {
        queryParamCount: 0,
        lowerUrl: String(url || "").toLowerCase()
      };
    }

    return {
      queryParamCount: Array.from(parsedUrl.searchParams.keys()).length,
      lowerUrl: parsedUrl.href.toLowerCase()
    };
  }

  function hasAnyTerm(text, terms) {
    return terms.some((term) => text.includes(term));
  }

  function detectSuspiciousScript(state, request) {
    if (request.resourceType !== "script" || !request.thirdParty) {
      return;
    }

    state.thirdPartyScriptCount += 1;
    const analysis = getUrlAnalysis(request.url);
    const reasons = [];

    if (request.url.length > 180) {
      reasons.push("URL longa");
    }
    if (analysis.queryParamCount >= 6) {
      reasons.push("muitos parametros");
    }
    const matchedTerms = SUSPICIOUS_SCRIPT_TERMS.filter((term) => analysis.lowerUrl.includes(term));
    if (matchedTerms.length > 0) {
      reasons.push(`termos suspeitos: ${matchedTerms.join(", ")}`);
    }

    if (reasons.length > 0) {
      state.suspiciousScripts.push({
        url: request.url,
        domain: request.targetDomain,
        timestamp: request.timestamp,
        reasons
      });
    }
  }

  function getCookieSyncTerms(url) {
    const parsedUrl = safeUrl(url);
    if (!parsedUrl) {
      return [];
    }

    const foundTerms = new Set();
    for (const key of parsedUrl.searchParams.keys()) {
      const normalizedKey = key.toLowerCase();
      if (COOKIE_SYNC_TERMS.includes(normalizedKey)) {
        foundTerms.add(normalizedKey);
      }
    }

    const urlTokens = `${parsedUrl.hostname} ${parsedUrl.pathname}`
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter(Boolean);

    for (const token of urlTokens) {
      for (const term of COOKIE_SYNC_PATH_TERMS) {
        if (token === term) {
          foundTerms.add(term);
        }
      }

      const looksLikeSyncEndpoint =
        token === "usersync" ||
        token === "cookiesync" ||
        token === "csync" ||
        token.endsWith("_sync") ||
        token.endsWith("-sync") ||
        (token.includes("sync") && token !== "async" && (token.includes("user") || token.includes("cookie")));

      if (looksLikeSyncEndpoint) {
        foundTerms.add("sync");
      }
    }

    return Array.from(foundTerms);
  }

  function getCookieSyncEventKey(request, terms) {
    const parsedUrl = safeUrl(request.url);
    if (!parsedUrl) {
      return `${request.targetDomain}|${request.resourceType}|${request.url}`;
    }

    return [
      request.targetDomain,
      request.resourceType,
      parsedUrl.pathname,
      terms.slice().sort().join(",")
    ].join("|");
  }

  function detectCookieSyncing(state, request) {
    if (!request.thirdParty) {
      return;
    }

    const foundTerms = getCookieSyncTerms(request.url);

    if (foundTerms.length === 0) {
      return;
    }

    const eventKey = getCookieSyncEventKey(request, foundTerms);
    if (state.cookieSyncing.some((event) => event.eventKey === eventKey)) {
      return;
    }

    state.cookieSyncing.push({
      eventKey,
      domain: request.targetDomain,
      url: shorten(request.url, 260),
      resourceType: request.resourceType,
      timestamp: request.timestamp,
      terms: Array.from(new Set(foundTerms))
    });
  }

  function shorten(value, maxLength) {
    const text = String(value || "");
    if (text.length <= maxLength) {
      return text;
    }
    return `${text.slice(0, maxLength - 3)}...`;
  }

  function onBeforeRequest(details) {
    if (details.tabId < 0) {
      return;
    }

    const parsedTarget = safeUrl(details.url);
    if (!parsedTarget) {
      return;
    }

    const state = details.type === "main_frame"
      ? resetTabState(details.tabId, details.url)
      : getOrCreateTabState(details.tabId, getPageUrlFromRequest(details));

    const targetDomain = normalizeHost(parsedTarget.hostname);
    const resourceType = incrementResourceCount(state, details.type);
    const thirdParty = details.type === "main_frame" ? false : isThirdParty(state.pageDomain, targetDomain);
    const request = {
      url: details.url,
      targetDomain,
      pageDomain: state.pageDomain,
      thirdParty,
      resourceType,
      tabId: details.tabId,
      timestamp: now()
    };

    state.updatedAt = request.timestamp;
    state.totalRequests += 1;
    state.requests.push(request);
    if (state.requests.length > 400) {
      state.requests.shift();
    }

    if (thirdParty) {
      rememberThirdPartyDomain(state, targetDomain, resourceType, details.url);
    }

    detectSuspiciousScript(state, request);
    detectCookieSyncing(state, request);
  }

  function onBeforeRedirect(details) {
    if (details.tabId < 0) {
      return;
    }

    const state = getOrCreateTabState(details.tabId, getPageUrlFromRequest(details));
    const fromUrl = safeUrl(details.url);
    const toUrl = safeUrl(details.redirectUrl);
    if (!fromUrl || !toUrl) {
      return;
    }

    const fromDomain = normalizeHost(fromUrl.hostname);
    const toDomain = normalizeHost(toUrl.hostname);
    if (fromDomain === toDomain) {
      return;
    }

    const thirdPartyTarget = isThirdParty(state.pageDomain, toDomain);
    state.redirects.push({
      from: shorten(details.url, 220),
      to: shorten(details.redirectUrl, 220),
      fromDomain,
      toDomain,
      thirdPartyTarget,
      resourceType: details.type || "outros",
      timestamp: now()
    });
  }

  function onHeadersReceived(details) {
    if (details.tabId < 0 || !details.responseHeaders) {
      return;
    }

    const state = getOrCreateTabState(details.tabId, getPageUrlFromRequest(details));
    const parsedUrl = safeUrl(details.url);
    const domain = parsedUrl ? normalizeHost(parsedUrl.hostname) : "";

    for (const header of details.responseHeaders) {
      const name = String(header.name || "").toLowerCase();
      if (name === "etag") {
        state.responseHeaders.etag.push({
          domain,
          url: shorten(details.url, 220),
          timestamp: now()
        });
      }
      if (name === "strict-transport-security") {
        state.responseHeaders.hsts.push({
          domain,
          url: shorten(details.url, 220),
          timestamp: now()
        });
      }
    }
  }

  async function updateCookiesForTab(tabId) {
    const state = tabState.get(tabId);
    if (!state || !state.pageDomain) {
      return;
    }

    const domains = new Set([
      state.pageDomain,
      getRegistrableDomain(state.pageDomain),
      ...Object.keys(state.thirdPartyDomains)
    ]);
    const cookieMap = new Map();

    try {
      for (const domain of domains) {
        try {
          const cookies = await api.cookies.getAll({ domain });
          for (const cookie of cookies) {
            const key = `${cookie.name}|${cookie.domain}|${cookie.path}|${cookie.storeId || ""}`;
            cookieMap.set(key, cookie);
          }
        } catch (error) {
          // Some domains or browser contexts may reject cookie queries.
        }
      }

      const items = Array.from(cookieMap.values()).map((cookie) => {
        const cookieDomain = normalizeHost(String(cookie.domain || "").replace(/^\./, ""));
        const firstParty = sameSiteDomain(state.pageDomain, cookieDomain);
        return {
          name: cookie.name,
          domain: cookie.domain,
          path: cookie.path,
          session: Boolean(cookie.session || !cookie.expirationDate),
          persistent: Boolean(cookie.expirationDate),
          firstParty,
          thirdParty: !firstParty
        };
      });

      state.cookies = {
        total: items.length,
        firstParty: items.filter((cookie) => cookie.firstParty).length,
        thirdParty: items.filter((cookie) => cookie.thirdParty).length,
        session: items.filter((cookie) => cookie.session).length,
        persistent: items.filter((cookie) => cookie.persistent).length,
        items,
        error: ""
      };
    } catch (error) {
      state.cookies.error = `Falha ao coletar cookies: ${error.message}`;
    }
  }

  function recordStorageSnapshot(tabId, payload) {
    const state = getOrCreateTabState(tabId, payload && payload.pageUrl);
    state.storage = {
      localStorage: payload.localStorage || emptyStorageArea("localStorage"),
      sessionStorage: payload.sessionStorage || emptyStorageArea("sessionStorage"),
      indexedDB: payload.indexedDB || state.storage.indexedDB
    };
    state.updatedAt = now();
  }

  function getCurrentPageDomain(state, entry) {
    if (state.pageDomain) {
      return state.pageDomain;
    }

    const parsedEntryUrl = safeUrl(entry.url);
    return parsedEntryUrl ? normalizeHost(parsedEntryUrl.hostname) : "";
  }

  function getNavigationTargetFromDetail(entry) {
    const detail = String(entry.detail || "");
    const toMatch = detail.match(/\bto=([^\s]+)/);
    const urlMatch = detail.match(/\burl=([^\s]+)/);
    const looksLikeUrl = /^([a-z]+:|\/|\.\/|\.\.\/)/i.test(detail);
    const rawTarget = toMatch ? toMatch[1] : urlMatch ? urlMatch[1] : looksLikeUrl ? detail : "";

    if (!rawTarget) {
      return null;
    }

    try {
      return new URL(rawTarget, entry.url || "http://invalid.local/");
    } catch (error) {
      try {
        return new URL(rawTarget, entry.url || "http://invalid.local/");
      } catch (innerError) {
        return null;
      }
    }
  }

  function classifyNavigationEvent(state, entry) {
    const targetUrl = getNavigationTargetFromDetail(entry);
    const sourceDomain = getCurrentPageDomain(state, entry);
    const targetDomain = targetUrl ? normalizeHost(targetUrl.hostname) : "";
    const lowerDetail = `${entry.api} ${entry.detail}`.toLowerCase();
    const reasons = [];

    if (targetDomain && sourceDomain && !sameSiteDomain(sourceDomain, targetDomain)) {
      reasons.push("navegacao para dominio diferente");
    }

    if (hasAnyTerm(lowerDetail, SUSPICIOUS_NAVIGATION_TERMS)) {
      reasons.push("termo suspeito na navegacao");
    }

    if ((entry.api === "window.location.assign" || entry.api === "window.location.replace") && reasons.length > 0) {
      reasons.push("redirecionamento programatico sensivel");
    }

    return {
      ...entry,
      targetUrl: targetUrl ? shorten(targetUrl.href, 240) : "",
      targetDomain,
      severity: reasons.length > 0 ? "suspicious" : "observed",
      reasons
    };
  }

  function isSuspiciousRedirect(redirect) {
    if (!redirect || !redirect.thirdPartyTarget) {
      return false;
    }

    const resourceType = redirect.resourceType || "outros";
    const redirectedPageFrame = resourceType === "main_frame" || resourceType === "sub_frame";
    const redirectText = `${redirect.from || ""} ${redirect.to || ""}`.toLowerCase();
    return redirectedPageFrame || hasAnyTerm(redirectText, SUSPICIOUS_NAVIGATION_TERMS);
  }

  function getSuspiciousRedirects(state) {
    return (state.redirects || []).filter(isSuspiciousRedirect);
  }

  function getHijackingCount(state) {
    return state.hijacking.length + getSuspiciousRedirects(state).length;
  }

  function recordPageMonitorEvent(tabId, event) {
    const state = getOrCreateTabState(tabId, event && event.pageUrl);
    const entry = {
      category: event.category || "unknown",
      api: event.api || "unknown",
      detail: event.detail || "",
      url: event.pageUrl || state.pageUrl,
      timestamp: event.timestamp || now()
    };

    if (entry.category === "canvas") {
      state.fingerprinting.canvas.push(entry);
    } else if (entry.category === "webgl") {
      state.fingerprinting.webgl.push(entry);
    } else if (entry.category === "audio") {
      state.fingerprinting.audio.push(entry);
    } else if (entry.category === "hijacking") {
      const navigationEntry = classifyNavigationEvent(state, entry);
      if (navigationEntry.severity === "suspicious") {
        state.hijacking.push(navigationEntry);
      } else {
        state.navigationEvents.push(navigationEntry);
      }
    }
  }

  function getClassification(score) {
    if (score >= 80) {
      return "Boa privacidade";
    }
    if (score >= 60) {
      return "Privacidade moderada";
    }
    if (score >= 40) {
      return "Atenção";
    }
    return "Alto risco de rastreamento";
  }

  function subtractWithReason(reasons, label, points) {
    const roundedPoints = Math.round(points);
    if (roundedPoints > 0) {
      reasons.push({ label, points: roundedPoints });
    }
    return roundedPoints;
  }

  function cappedHalfPoint(count, maxPoints) {
    return Math.min(Math.ceil(count / 2), maxPoints);
  }

  function calculatePrivacyScore(state) {
    const reasons = [];
    let deductions = 0;
    const thirdPartyDomainCount = Object.keys(state.thirdPartyDomains).length;
    const hasLocalStorage = state.storage.localStorage && state.storage.localStorage.count > 0;
    const hasSessionStorage = state.storage.sessionStorage && state.storage.sessionStorage.count > 0;
    const hasIndexedDB = state.storage.indexedDB && state.storage.indexedDB.count > 0;
    const hasCanvas = state.fingerprinting.canvas.length > 0;
    const hasWebgl = state.fingerprinting.webgl.length > 0;
    const hasAudio = state.fingerprinting.audio.length > 0;
    const hasCookieSyncing = state.cookieSyncing.length > 0;
    const hasHijacking = getHijackingCount(state) > 0;
    const hasSupercookieSignal = state.responseHeaders.etag.length > 0 || state.responseHeaders.hsts.length > 0;
    const storagePenalty = Math.min(
      (hasLocalStorage ? 3 : 0) +
      (hasSessionStorage ? 2 : 0) +
      (hasIndexedDB ? 4 : 0),
      9
    );

    deductions += subtractWithReason(
      reasons,
      "Dominios de terceira parte",
      Math.min(thirdPartyDomainCount, 12)
    );
    deductions += subtractWithReason(
      reasons,
      "Scripts de terceira parte",
      cappedHalfPoint(state.thirdPartyScriptCount, 8)
    );
    deductions += subtractWithReason(
      reasons,
      "Cookies de terceira parte",
      Math.min(state.cookies.thirdParty, 8)
    );
    deductions += subtractWithReason(
      reasons,
      "Cookies persistentes",
      cappedHalfPoint(state.cookies.persistent, 6)
    );
    deductions += subtractWithReason(reasons, "Uso de armazenamento local", storagePenalty);
    deductions += subtractWithReason(reasons, "Eventos de Canvas fingerprinting", hasCanvas ? 10 : 0);
    deductions += subtractWithReason(reasons, "Eventos de WebGL fingerprinting", hasWebgl ? 10 : 0);
    deductions += subtractWithReason(reasons, "Eventos de AudioContext fingerprinting", hasAudio ? 10 : 0);
    deductions += subtractWithReason(reasons, "Possivel cookie syncing", hasCookieSyncing ? 6 : 0);
    deductions += subtractWithReason(reasons, "Possivel hijacking/hooking", hasHijacking ? 10 : 0);
    deductions += subtractWithReason(reasons, "Possivel supercookie via ETag/HSTS", hasSupercookieSignal ? 3 : 0);

    const value = Math.max(0, Math.min(100, 100 - deductions));
    return {
      value,
      classification: getClassification(value),
      reasons
    };
  }

  function publicReport(state) {
    const suspiciousRedirects = getSuspiciousRedirects(state);
    state.score = calculatePrivacyScore(state);
    return JSON.parse(JSON.stringify({
      ...state,
      thirdPartyDomainCount: Object.keys(state.thirdPartyDomains).length,
      suspiciousScriptCount: state.suspiciousScripts.length,
      navigationEventCount: state.navigationEvents.length,
      suspiciousRedirects,
      suspiciousRedirectCount: suspiciousRedirects.length,
      hijackingCount: state.hijacking.length + suspiciousRedirects.length,
      supercookies: {
        etagCount: state.responseHeaders.etag.length,
        hstsCount: state.responseHeaders.hsts.length
      }
    }));
  }

  async function getTabReport(tabId) {
    const state = tabState.get(tabId) || createInitialState(tabId, "");
    if (tabState.has(tabId)) {
      await updateCookiesForTab(tabId);
    }
    return publicReport(state);
  }

  api.webRequest.onBeforeRequest.addListener(
    onBeforeRequest,
    { urls: ["<all_urls>"] }
  );

  api.webRequest.onBeforeRedirect.addListener(
    onBeforeRedirect,
    { urls: ["<all_urls>"] }
  );

  api.webRequest.onHeadersReceived.addListener(
    onHeadersReceived,
    { urls: ["<all_urls>"] },
    ["responseHeaders"]
  );

  api.runtime.onMessage.addListener((message, sender) => {
    const tabId = message && Number.isInteger(message.tabId)
      ? message.tabId
      : sender && sender.tab
        ? sender.tab.id
        : -1;

    if (!message || tabId < 0) {
      return undefined;
    }

    if (message.type === "storage_snapshot") {
      recordStorageSnapshot(tabId, message.payload || {});
      return Promise.resolve({ ok: true });
    }

    if (message.type === "page_monitor_event") {
      recordPageMonitorEvent(tabId, message.event || {});
      return Promise.resolve({ ok: true });
    }

    if (message.type === "get_tab_report") {
      return getTabReport(tabId);
    }

    return undefined;
  });

  api.tabs.onRemoved.addListener((tabId) => {
    tabState.delete(tabId);
  });

  api.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (changeInfo.status === "loading" && changeInfo.url) {
      resetTabState(tabId, changeInfo.url);
    }
  });
}());
