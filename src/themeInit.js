try {
  const cachedTheme = localStorage.getItem('auth_theme');
  if (cachedTheme === 'light' || cachedTheme === 'dark') {
    document.documentElement.dataset.theme = cachedTheme;
  }
  const cachedScale = localStorage.getItem('auth_scale');
  if (cachedScale === '85' || cachedScale === '100' || cachedScale === '115' || cachedScale === '125') {
    document.documentElement.dataset.scale = cachedScale;
  }
} catch {}
