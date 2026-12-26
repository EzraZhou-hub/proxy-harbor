<script setup lang="ts">
withDefaults(defineProps<{ name: string; size?: number; filled?: boolean }>(), { size: 20 })
const paths: Record<string, string> = {
 grid: 'M3 10 12 3l9 7v9a2 2 0 0 1-2 2h-4v-7H9v7H5a2 2 0 0 1-2-2Z',
 apps: 'M5.5 3.5h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2v-3q0-2 2-2Zm10 0h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2v-3q0-2 2-2Zm-10 10h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2v-3q0-2 2-2Zm10 0h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2v-3q0-2 2-2Z',
 proxy: 'M5 4h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM5 14h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2v-2q0-2 2-2ZM7 7h.01 M7 17h.01 M15 7h2 M15 17h2',
 activity: 'M2 12h5l3.5-8 4 16 3-8H22',
 arrow: 'M9 5l7 7-7 7',
 sun: 'M16.5 12a4.5 4.5 0 1 1-9 0 4.5 4.5 0 0 1 9 0ZM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19',
 moon: 'M21 14.3A9 9 0 1 1 9.7 3 8.5 8.5 0 0 0 21 14.3Z',
 system: 'M5 4h14q2 0 2 2v9q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM9 21h6M12 17v4',
 person: 'M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0',
 clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3.5 2',
 stop: 'M8 5h8q3 0 3 3v8q0 3-3 3H8q-3 0-3-3V8q0-3 3-3Z',
 plus: 'M12 5v14 M5 12h14', refresh: 'M20 7v5h-5 M4 17v-5h5 M6 7a7 7 0 0 1 12-2l2 3 M4 16l2 3a7 7 0 0 0 12-2',
 folder: 'M3 7V5h6l2 2h10v13H3z', shield: 'M12 2.5l8 3V11c0 6-8 10.5-8 10.5S4 17 4 11V5.5Z M8.5 11.5l2.5 2.5 4.5-5',
 check: 'M5 12l4 4L19 6', close: 'M6 6l12 12 M6 18L18 6', edit: 'M15 4l5 5 M4 20l5-1L21 7l-5-5L4 14z',
 trash: 'M3 6h18 M9 6V3h6v3 M5 6l1 15h12l1-15 M10 10v7 M14 10v7',
 download: 'M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5',
 info: 'M12 11v6 M12 7h.01 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
 globe: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3c5 5 5 13 0 18-5-5-5-13 0-18',
 lock: 'M7 10V7a5 5 0 0 1 10 0v3 M5 10h14v11H5z M12 14v3',
 tray: 'M4 13l3-8h10l3 8v6H4z M4 13h5l1 2h4l1-2h5',
}
const solid: Record<string, string> = {
 proxy: 'M5 3h14q3 0 3 3v2q0 3-3 3H5q-3 0-3-3V6q0-3 3-3ZM5 13h14q3 0 3 3v2q0 3-3 3H5q-3 0-3-3v-2q0-3 3-3ZM6 6h2v2H6ZM6 16h2v2H6ZM14 6h4v2h-4ZM14 16h4v2h-4Z',
 activity: 'M7 2h10q5 0 5 5v10q0 5-5 5H7q-5 0-5-5V7q0-5 5-5Zm-3 9v2h4.5l2-4 3 10 3.5-6h3v-2h-4l-2 3-3-10-3.7 7Z',
}
</script>
<template>
 <svg :width="size" :height="size" viewBox="0 0 24 24" fill="none" stroke="currentColor"
  stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <g v-if="name === 'claude'" fill="currentColor" stroke="none">
   <path v-for="n in 12" :key="n" :transform="`rotate(${30*n-10} 12 12)`" d="M11 12 10.5 1.6Q12 .4 13.5 1.6L13 12 12 14Z"/>
  </g>
  <path v-else-if="filled" :d="solid[name] || paths[name]" fill="currentColor" fill-rule="evenodd" :stroke-width="solid[name] ? 0 : 1"/>
  <path v-else :d="paths[name] || paths.info"/>
 </svg>
</template>
