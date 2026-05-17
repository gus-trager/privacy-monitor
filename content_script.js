(function () {
  "use strict";

  const api = typeof browser !== "undefined" ? browser : chrome;
  const PAGE_EVENT_SOURCE = "privacy-monitor-page";
  let injected = false;

  function approximateSize(value) {
    try {
      return new Blob([String(value)]).size;
    } catch (error) {
      return String(value || "").length;
    }
  }

  function collectStorageArea(storage, type) {
    const result = {
      type,
      used: false,
      count: 0,
      keys: [],
      totalSize: 0,
      domain: location.hostname,
      error: ""
    };

    try {
      if (!storage) {
        result.error = `${type} indisponivel.`;
        return result;
      }

      result.count = storage.length;
      result.used = storage.length > 0;
      for (let index = 0; index < storage.length; index += 1) {
        const key = storage.key(index);
        let size = 0;
        try {
          size = approximateSize(storage.getItem(key));
        } catch (error) {
          size = 0;
        }
        result.totalSize += size;
        result.keys.push({ name: key, size });
      }
    } catch (error) {
      result.error = error.message;
    }

    return result;
  }

  async function collectIndexedDB() {
    const result = {
      supported: false,
      count: 0,
      databases: [],
      message: "Listagem de IndexedDB nao suportada neste ambiente.",
      domain: location.hostname
    };

    try {
      if (!window.indexedDB || typeof window.indexedDB.databases !== "function") {
        return result;
      }

      const databases = await window.indexedDB.databases();
      result.supported = true;
      result.databases = (databases || []).map((database) => ({
        name: database.name || "(sem nome)",
        version: database.version || ""
      }));
      result.count = result.databases.length;
      result.message = result.count > 0
        ? "IndexedDB detectado."
        : "Nenhum banco IndexedDB listado.";
    } catch (error) {
      result.message = `Falha ao listar IndexedDB: ${error.message}`;
    }

    return result;
  }

  async function sendStorageSnapshot() {
    const payload = {
      pageUrl: location.href,
      pageDomain: location.hostname,
      timestamp: new Date().toISOString(),
      localStorage: collectStorageArea(window.localStorage, "localStorage"),
      sessionStorage: collectStorageArea(window.sessionStorage, "sessionStorage"),
      indexedDB: await collectIndexedDB()
    };

    try {
      await api.runtime.sendMessage({
        type: "storage_snapshot",
        payload
      });
    } catch (error) {
      // The background script can be unavailable during navigation.
    }

    return payload;
  }

  function injectPageMonitor() {
    if (injected) {
      return;
    }

    injected = true;
    try {
      const script = document.createElement("script");
      script.src = api.runtime.getURL("page_fingerprinting.js");
      script.async = false;
      script.onload = function () {
        this.remove();
      };
      (document.documentElement || document.head || document.body).appendChild(script);
    } catch (error) {
      // Pages with strict policies can block injection; the rest of the content script still works.
    }
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== PAGE_EVENT_SOURCE) {
      return;
    }

    try {
      api.runtime.sendMessage({
        type: "page_monitor_event",
        event: event.data.event
      });
    } catch (error) {
      // Ignore transient navigation failures.
    }
  });

  api.runtime.onMessage.addListener((message) => {
    if (message && message.type === "collect_storage_now") {
      return sendStorageSnapshot();
    }
    return undefined;
  });

  injectPageMonitor();
  sendStorageSnapshot();
}());
