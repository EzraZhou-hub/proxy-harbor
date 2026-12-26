<script setup lang="ts">
import catalog from '../data/claude-code-domains.json'
const count = catalog.groups.reduce((sum, group) => sum + group.domains.length, 0)
</script>

<template>
  <details class="panel detail-panel domain-reference">
    <summary>Claude Code 候选域名（{{ count }} 个）</summary>
    <p class="muted-copy">清单来自 {{ catalog.sourceDocument }}（{{ catalog.extractedOn }}），仅供参考。此处未记录实际访问，第三方域名也可能由其他应用使用。</p>
    <div class="domain-groups">
      <div v-for="group in catalog.groups" :key="group.name">
        <h3>{{ group.name }}</h3>
        <ul><li v-for="domain in group.domains" :key="domain"><code>{{ domain }}</code></li></ul>
      </div>
    </div>
    <p class="muted-copy">固定出口要求适用于受管应用的所有目标，包括清单以外的域名和直接使用 IP 地址的连接。</p>
  </details>
</template>

<style scoped>
.domain-reference p { max-width: 42em; margin-top: 12px; }
.domain-groups { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 270px), 1fr)); gap: 24px; margin-block: 24px; }
ul { margin: 8px 0 0; padding: 0; list-style: none; line-height: 1.8; }
code { font-size: var(--small); color: var(--muted); }
</style>
