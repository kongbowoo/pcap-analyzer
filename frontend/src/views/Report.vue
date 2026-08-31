<template>
  <section class="report panel">
    <h2>分析报告导出</h2>
    <p class="muted">
      报告包含文件元信息、流量统计摘要、协议分布、Top 会话/端点与全部告警明细。
    </p>
    <div class="actions">
      <button @click="download('html')">下载 HTML 报告</button>
      <button class="ghost" @click="download('json')">下载 JSON 报告</button>
      <a :href="previewUrl" target="_blank" rel="noopener">
        <button class="ghost">新窗口预览</button>
      </a>
    </div>
    <p class="muted hint">HTML 格式适合归档与汇报，JSON 格式便于程序化处理。</p>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { api } from '../api'

const props = defineProps<{ taskId: string }>()

const previewUrl = computed(() => api.reportUrl(props.taskId, 'html'))

function download(format: 'html' | 'json') {
  const url = api.reportUrl(props.taskId, format)
  const a = document.createElement('a')
  a.href = url
  a.download = `analysis-report-${props.taskId.slice(0, 8)}.${format}`
  a.click()
}
</script>

<style scoped>
.report { max-width: 640px; }
.actions { display: flex; gap: 0.8rem; margin: 1rem 0 0.5rem; }
.actions a { text-decoration: none; }
.hint { margin-top: 0.5rem; }
</style>
