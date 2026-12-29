import { ref } from 'vue'
type Theme = 'light' | 'dark'
function initial(): Theme {
  try { const saved = localStorage.getItem('pcap-theme'); if (saved === 'light' || saved === 'dark') return saved } catch {}
  return 'dark'
}
export const theme = ref<Theme>(initial())
export function applyTheme(value: Theme) {
  theme.value = value
  document.documentElement.dataset.theme = value
  try { localStorage.setItem('pcap-theme', value) } catch {}
}
export function toggleTheme() { applyTheme(theme.value === 'dark' ? 'light' : 'dark') }
applyTheme(theme.value)
