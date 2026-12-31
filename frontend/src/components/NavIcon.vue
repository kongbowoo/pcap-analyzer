<template>
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path :d="paths[name] || paths.tasks" />
  </svg>
</template>
<script setup lang="ts">
defineProps<{ name: string }>()
const paths: Record<string,string> = {
  tasks:'M3 7h7l2 2h9v11H3z M3 7V4h7l2 3',
  overview:'M3 3h18v18H3z M7 16v-4 M12 16V7 M17 16v-7',
  packets:'M3 5h18 M3 10h18 M3 15h18 M3 20h18 M7 5v15',
  flows:'M3 7h17l-4-4 M20 7l-4 4 M21 17H4l4-4 M4 17l4 4',
  alerts:'M12 3l9 17H3z M12 9v5 M12 17h.01',
  report:'M6 3h8l4 4v14H6z M14 3v5h4 M9 12h6 M9 16h6',
  menu:'M4 6h16 M4 12h16 M4 18h16',
  collapse:'M4 4h16v16H4z M9 4v16 M15 9l-3 3 3 3',
  sun:'M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l2 2 M17 17l2 2 M5 19l2-2 M17 7l2-2 M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10',
  moon:'M20 15A9 9 0 0 1 9 4a9 9 0 1 0 11 11z',
  key:'M14 10a5 5 0 1 0-4 4L3 21v-4l4-4 M16 8h.01',
  logout:'M10 4H4v16h6 M10 12h11l-4-4 M21 12l-4 4',
  upload:'M12 16V3 M7 8l5-5 5 5 M4 16v5h16v-5',
  close:'M6 6l12 12 M18 6L6 18'
}
</script>
<style scoped>svg{width:19px;height:19px;flex:0 0 19px}</style>
