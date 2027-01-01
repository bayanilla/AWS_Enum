"use strict";
// Loaded before the page is drawn, so it opens in the chosen theme without a flash of another one.
const THEMES = [
  ["graphite", "Graphite"], ["dark", "SOC Dark"], ["amphibious", "Amphibious"], ["olive-drab", "Olive Drab"],
  ["matrix", "Matrix"], ["high-contrast", "High Contrast"], ["light", "Light"],
];
function setTheme(name) {
  const known = THEMES.some(([id]) => id === name) ? name : THEMES[0][0];
  document.documentElement.dataset.theme = known;
  return known;
}
{
  let saved = "";
  try { saved = localStorage.getItem("aws-enum-theme"); } catch { /* storage is blocked, so use the default */ }
  setTheme(saved);
}
