(function () {
  try {
    var raw = localStorage.getItem('nava_appearance_settings_v1');
    var parsed = raw ? JSON.parse(raw) : null;
    var mode = parsed && parsed.mode ? parsed.mode : 'light';
    var prefersDark =
      window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
    var isDark = mode === 'dark' || (mode === 'system' && prefersDark);
    if (parsed && parsed.scheduleEnabled && parsed.scheduleStart && parsed.scheduleEnd) {
      var now = new Date();
      var mins = now.getHours() * 60 + now.getMinutes();
      var s = parsed.scheduleStart.split(':').map(Number);
      var e = parsed.scheduleEnd.split(':').map(Number);
      if (s.length === 2 && e.length === 2) {
        var startM = s[0] * 60 + s[1];
        var endM = e[0] * 60 + e[1];
        var inSchedule =
          startM <= endM
            ? mins >= startM && mins < endM
            : mins >= startM || mins < endM;
        if (inSchedule) isDark = true;
      }
    }
    if (isDark) {
      document.documentElement.classList.add('dark');
    }
    if (parsed && parsed.softContrast) {
      document.documentElement.setAttribute('data-soft-contrast', 'true');
    }
    if (parsed && parsed.textSize) {
      document.documentElement.setAttribute('data-text-size', parsed.textSize);
    }
    if (parsed && parsed.reduceMotion) {
      document.documentElement.setAttribute('data-reduce-motion', 'true');
    }
  } catch (_) {}
})();
