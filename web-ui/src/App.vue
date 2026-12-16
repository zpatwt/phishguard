<script setup lang="ts">
import {
  NConfigProvider,
  NDialogProvider,
  NMessageProvider,
  darkTheme,
  dateZhCN,
  zhCN,
  type GlobalThemeOverrides,
} from 'naive-ui'

const themeOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: '#14b8a6',
    primaryColorHover: '#2dd4bf',
    primaryColorPressed: '#0d9488',
    primaryColorSuppl: '#5eead4',
    textColorBase: '#eef7f6',
    bodyColor: '#060d10',
    cardColor: '#0d191e',
    modalColor: '#0d191e',
    popoverColor: '#102127',
    inputColor: '#071114',
    borderColor: 'rgba(94, 234, 212, 0.2)',
    infoColor: '#2dd4bf',
    successColor: '#34d399',
    warningColor: '#fbbf24',
    errorColor: '#fb7185',
    borderRadius: '10px',
    fontFamily:
      "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', sans-serif",
    fontFamilyMono:
      "'Fira Code', 'JetBrains Mono', 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
  },
  Drawer: {
    color: '#0a1519',
  },
  Button: {
    textColorPrimary: '#031513',
    textColorHoverPrimary: '#031513',
    textColorPressedPrimary: '#031513',
    textColorFocusPrimary: '#031513',
    fontWeight: '700',
  },
  Tabs: {
    tabFontWeightActive: '700',
  },
}
</script>

<template>
  <NConfigProvider
    :theme="darkTheme"
    :theme-overrides="themeOverrides"
    :locale="zhCN"
    :date-locale="dateZhCN"
  >
    <NMessageProvider>
      <NDialogProvider>
        <router-view />
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>
