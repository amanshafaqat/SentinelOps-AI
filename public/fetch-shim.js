// Defensive shim: Ensure window.fetch has both a getter and setter
// to prevent "Cannot set property fetch of #<Window> which has only a getter"
// when injected dev tools or iframe host scripts wrap window.fetch.
(function () {
  try {
    var origFetch = typeof window !== 'undefined' && window.fetch ? window.fetch.bind(window) : null;
    var currentFetch = origFetch;
    Object.defineProperty(window, 'fetch', {
      get: function () {
        return currentFetch;
      },
      set: function (newFetch) {
        currentFetch = typeof newFetch === 'function' ? newFetch : origFetch;
      },
      configurable: true,
      enumerable: true,
    });
  } catch (e) {
    // Ignore if environment prevents redefinition
  }
})();
