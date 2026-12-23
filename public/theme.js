// Restore the chosen theme before the first paint, including under a strict script policy.
try {
  const theme = localStorage.getItem('threat-globe:theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch {
  // Keep the default theme if storage is unavailable.
}
