(function () {
  "use strict";

  const SOURCE = "privacy-monitor-page";
  const FLAG = "__privacyMonitorInjected";

  if (window[FLAG]) {
    return;
  }
  window[FLAG] = true;

  function emit(category, api, detail) {
    try {
      window.postMessage({
        source: SOURCE,
        event: {
          category,
          api,
          detail: detail || "",
          pageUrl: window.location.href,
          timestamp: new Date().toISOString()
        }
      }, "*");
    } catch (error) {
      // Monitoring must never break the page being visited.
    }
  }

  function patchMethod(target, methodName, category, apiName, detailBuilder) {
    try {
      if (!target || typeof target[methodName] !== "function") {
        return;
      }

      const original = target[methodName];
      if (original.__privacyMonitorWrapped) {
        return;
      }

      const wrapped = function (...args) {
        try {
          const detail = typeof detailBuilder === "function" ? detailBuilder(args) : "";
          emit(category, apiName, detail);
        } catch (error) {
          emit(category, apiName, "");
        }
        return original.apply(this, args);
      };

      Object.defineProperty(wrapped, "__privacyMonitorWrapped", {
        value: true,
        configurable: false
      });
      Object.defineProperty(target, methodName, {
        value: wrapped,
        configurable: true,
        writable: true
      });
    } catch (error) {
      // Some native prototypes are not writable in restricted pages.
    }
  }

  function stringifyArgument(args) {
    return args.length > 0 ? String(args[0]) : "";
  }

  function patchCanvas() {
    patchMethod(
      window.HTMLCanvasElement && window.HTMLCanvasElement.prototype,
      "toDataURL",
      "canvas",
      "HTMLCanvasElement.toDataURL",
      (args) => `type=${args[0] || "default"}`
    );

    patchMethod(
      window.CanvasRenderingContext2D && window.CanvasRenderingContext2D.prototype,
      "getImageData",
      "canvas",
      "CanvasRenderingContext2D.getImageData",
      (args) => `x=${args[0]}, y=${args[1]}, w=${args[2]}, h=${args[3]}`
    );
  }

  function patchWebGLContext(contextConstructor, label) {
    if (!contextConstructor || !contextConstructor.prototype) {
      return;
    }

    patchMethod(
      contextConstructor.prototype,
      "getParameter",
      "webgl",
      `${label}.getParameter`,
      stringifyArgument
    );

    patchMethod(
      contextConstructor.prototype,
      "getExtension",
      "webgl",
      `${label}.getExtension`,
      (args) => {
        const name = String(args[0] || "");
        return name === "WEBGL_debug_renderer_info"
          ? "WEBGL_debug_renderer_info"
          : `extension=${name}`;
      }
    );
  }

  function patchWebGL() {
    patchWebGLContext(window.WebGLRenderingContext, "WebGLRenderingContext");
    patchWebGLContext(window.WebGL2RenderingContext, "WebGL2RenderingContext");
  }

  function patchAudioContextPrototype(prototype, label) {
    patchMethod(
      prototype,
      "createOscillator",
      "audio",
      `${label}.createOscillator`
    );

    patchMethod(
      prototype,
      "createDynamicsCompressor",
      "audio",
      `${label}.createDynamicsCompressor`
    );
  }

  function patchAudio() {
    const AudioContextConstructor = window.AudioContext || window.webkitAudioContext;
    if (AudioContextConstructor && AudioContextConstructor.prototype) {
      patchAudioContextPrototype(AudioContextConstructor.prototype, "AudioContext");
    }

    if (window.OfflineAudioContext && window.OfflineAudioContext.prototype) {
      patchAudioContextPrototype(window.OfflineAudioContext.prototype, "OfflineAudioContext");
    }
  }

  function patchHistoryAndLocation() {
    patchMethod(
      window.history,
      "pushState",
      "hijacking",
      "history.pushState",
      (args) => `url=${args[2] || ""}`
    );

    patchMethod(
      window.history,
      "replaceState",
      "hijacking",
      "history.replaceState",
      (args) => `url=${args[2] || ""}`
    );

    try {
      const locationPrototype = Object.getPrototypeOf(window.location);
      patchMethod(
        locationPrototype,
        "assign",
        "hijacking",
        "window.location.assign",
        stringifyArgument
      );
      patchMethod(
        locationPrototype,
        "replace",
        "hijacking",
        "window.location.replace",
        stringifyArgument
      );
    } catch (error) {
      // Location methods are often protected by the browser.
    }

    try {
      let lastHref = window.location.href;
      window.setInterval(() => {
        const currentHref = window.location.href;
        if (currentHref !== lastHref) {
          emit("hijacking", "window.location.href", `from=${lastHref} to=${currentHref}`);
          lastHref = currentHref;
        }
      }, 1000);
    } catch (error) {
      // Polling is a best-effort signal for href changes.
    }
  }

  patchCanvas();
  patchWebGL();
  patchAudio();
  patchHistoryAndLocation();
}());
