import { computed, shallowRef, watch } from 'vue'
import { defineStore } from 'pinia'
import { darkTheme, type GlobalThemeOverrides } from 'naive-ui'

export type ThemeId = 'hook' | 'cyber' | 'oled' | 'bento'

export interface ThemeMeta {
  id: ThemeId
  shortLabel: string
  name: string
  isDark: boolean
}

export const THEME_OPTIONS: ThemeMeta[] = [
  { id: 'hook', shortLabel: '斩钩盾', name: '斩钩盾 · 松石青昼间', isDark: false },
  { id: 'cyber', shortLabel: 'A 赛博', name: 'A · 硬核赛博暗夜', isDark: true },
  { id: 'oled', shortLabel: 'B OLED', name: 'B · 极客 OLED 暗黑', isDark: true },
  { id: 'bento', shortLabel: 'C Bento', name: 'C · 模块化 Bento 极简', isDark: false },
]

const STORAGE_KEY = 'pg_theme_preset'

function readInitialTheme(): ThemeId {
  try {
    const saved = localStorage.getItem(STORAGE_KEY) as ThemeId | null
    if (saved && THEME_OPTIONS.some((t) => t.id === saved)) return saved
  } catch {
    /* ignore */
  }
  return 'hook'
}

export const useThemeStore = defineStore('theme', () => {
  const current = shallowRef<ThemeId>(readInitialTheme())

  const meta = computed(
    () => THEME_OPTIONS.find((t) => t.id === current.value) || THEME_OPTIONS[0]
  )
  const isDark = computed(() => meta.value.isDark)
  const naiveTheme = computed(() => (isDark.value ? darkTheme : null))

  const naiveOverrides = computed<GlobalThemeOverrides>(() => {
    const id = current.value
    if (id === 'cyber') {
      return {
        common: {
          primaryColor: '#00ff41',
          primaryColorHover: '#34ff6a',
          primaryColorPressed: '#00cc33',
          primaryColorSuppl: '#00ff41',
          textColorBase: '#e6f4ea',
          bodyColor: '#040805',
          cardColor: '#0b140e',
          modalColor: '#0b140e',
          popoverColor: '#0e1912',
          inputColor: '#07100a',
          borderColor: 'rgba(0, 255, 65, 0.25)',
          errorColor: '#ff3333',
          warningColor: '#f59e0b',
          successColor: '#00ff41',
          infoColor: '#00ff41',
          borderRadius: '6px',
        },
        Button: {
          textColorPrimary: '#041207',
          textColorHoverPrimary: '#041207',
          textColorPressedPrimary: '#041207',
          textColorFocusPrimary: '#041207',
          fontWeight: '700',
        },
      }
    }
    if (id === 'oled') {
      return {
        common: {
          primaryColor: '#22c55e',
          primaryColorHover: '#4ade80',
          primaryColorPressed: '#16a34a',
          primaryColorSuppl: '#38bdf8',
          textColorBase: '#f8fafc',
          bodyColor: '#0b1120',
          cardColor: '#162033',
          modalColor: '#162033',
          popoverColor: '#1e293b',
          inputColor: '#0f172a',
          borderColor: '#334155',
          errorColor: '#ef4444',
          warningColor: '#f59e0b',
          successColor: '#22c55e',
          infoColor: '#38bdf8',
          borderRadius: '10px',
        },
        Button: {
          textColorPrimary: '#062010',
          textColorHoverPrimary: '#062010',
          textColorPressedPrimary: '#062010',
          textColorFocusPrimary: '#062010',
          fontWeight: '600',
        },
      }
    }
    if (id === 'bento') {
      return {
        common: {
          primaryColor: '#2563eb',
          primaryColorHover: '#1d4ed8',
          primaryColorPressed: '#1e40af',
          primaryColorSuppl: '#7c3aed',
          infoColor: '#2563eb',
          successColor: '#10b981',
          warningColor: '#f59e0b',
          errorColor: '#dc2626',
          borderRadius: '14px',
        },
        Button: { fontWeight: '600' },
        Tabs: { tabFontWeightActive: '700' },
      }
    }
    return {
      common: {
        primaryColor: '#0f766e',
        primaryColorHover: '#0d9488',
        primaryColorPressed: '#115e59',
        primaryColorSuppl: '#14b8a6',
        infoColor: '#0f766e',
        successColor: '#059669',
        warningColor: '#d97706',
        errorColor: '#e11d48',
        borderRadius: '10px',
      },
      Button: { fontWeight: '600' },
      Tabs: { tabFontWeightActive: '700' },
    }
  })

  function setTheme(id: ThemeId) {
    current.value = id
    try {
      localStorage.setItem(STORAGE_KEY, id)
    } catch {
      /* ignore */
    }
  }

  watch(
    current,
    (val) => {
      if (typeof document !== 'undefined') {
        document.documentElement.setAttribute('data-theme', val)
      }
    },
    { immediate: true }
  )

  return { current, meta, isDark, naiveTheme, naiveOverrides, setTheme }
})
