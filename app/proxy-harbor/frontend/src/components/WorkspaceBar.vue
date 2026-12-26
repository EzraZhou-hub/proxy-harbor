<script setup lang="ts">
import { ref, watch } from 'vue'
import Icon from './AppIcon.vue'
import buildInfo from '../../../build/windows/info.json'

const props = defineProps<{
 items: readonly { id: string; name: string; icon: string }[]
 active: number
}>()
const emit = defineEmits<{ select: [index: number] }>()
const nav = ref<HTMLElement>()

function onNavKey(event: KeyboardEvent, index: number) {
 const count = props.items.length
 const dest = ({
  ArrowLeft: (index + count - 1) % count,
  ArrowRight: (index + 1) % count,
  Home: 0, End: count - 1,
 } as Record<string, number>)[event.key]
 if (dest === undefined || event.altKey || event.metaKey || event.ctrlKey) return
 event.preventDefault()
 nav.value?.querySelectorAll('button')[dest]?.focus({ preventScroll: true })
 emit('select', dest)
}

const themes = [
 { id: 'auto', icon: 'system', label: '跟随系统' },
 { id: 'light', icon: 'sun', label: '浅色' },
 { id: 'dark', icon: 'moon', label: '深色' },
]
const key = 'proxy-harbor.appearance'
const theme = ref('auto')
try {
 const saved = localStorage.getItem(key)
 if (saved && themes.some(item => item.id === saved)) theme.value = saved
} catch { /* Storage can be disabled in an embedded webview. */ }
watch(theme, (value, previous) => {
 document.documentElement.dataset.fdTheme = value
 if (previous !== undefined) {
  try { localStorage.setItem(key, value) } catch { /* Keep the in-memory preference. */ }
 }
}, { immediate: true })
</script>

<template>
 <header class="workspace-bar">
  <div class="brand">
   <img src="/harbor.png" alt="" width="48" height="48" draggable="false" />
   <div><strong>Proxy Harbor</strong><span>桌面版 · v{{ buildInfo.fixed.product_version }}</span></div>
  </div>
  <nav ref="nav" class="fd-tabbar" aria-label="主导航" data-fd-minimize="off"
   :style="{ '--fd-tab-i': active, '--fd-tab-n': items.length }">
   <button v-for="(item, index) in items" :key="item.id" class="fd-tabbar__item"
    :aria-current="active === index ? 'page' : undefined" @click="emit('select', index)" @keydown="onNavKey($event, index)">
    <Icon :name="item.icon" :size="21" :filled="active === index" /><span>{{ item.name }}</span>
   </button>
  </nav>
  <div class="appearance glass fd-segmented" role="group" aria-label="界面外观"
   :style="{ '--segment': themes.findIndex(t => t.id === theme) }">
   <label v-for="item in themes" :key="item.id" :title="item.label">
    <input v-model="theme" type="radio" name="appearance" :value="item.id" :aria-label="item.label" />
    <Icon :name="item.icon" :size="19" />
   </label>
  </div>
 </header>
</template>
