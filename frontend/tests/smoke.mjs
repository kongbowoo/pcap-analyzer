import assert from 'node:assert/strict'
import { mkdir } from 'node:fs/promises'
import { chromium } from 'playwright'

const base = process.env.SMOKE_URL ?? 'http://127.0.0.1:4173'
const output = process.env.SMOKE_OUTPUT ?? 'smoke-output'
await mkdir(output, { recursive: true })

// Standard little-endian PCAP, with two offline synthetic TCP frames.
function fixture() {
  const header = Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')
  const frames = []
  for (const [sport, dport] of [[40000, 80], [80, 40000]]) {
    const f = Buffer.alloc(54)
    Buffer.from('001122334455aabbccddeeff0800', 'hex').copy(f)
    f[14] = 0x45
    f.writeUInt16BE(40, 16)
    f[22] = 64
    f[23] = 6
    Buffer.from([192, 0, 2, sport === 40000 ? 1 : 2]).copy(f, 26)
    Buffer.from([192, 0, 2, sport === 40000 ? 2 : 1]).copy(f, 30)
    f.writeUInt16BE(sport, 34)
    f.writeUInt16BE(dport, 36)
    f.writeUInt32BE(1000, 38)
    f[46] = 0x50
    f[47] = sport === 40000 ? 0x02 : 0x12
    const record = Buffer.alloc(16)
    record.writeUInt32LE(1700000000 + frames.length, 0)
    record.writeUInt32LE(f.length, 8)
    record.writeUInt32LE(f.length, 12)
    frames.push(Buffer.concat([record, f]))
  }
  return Buffer.concat([header, ...frames])
}

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1600, height: 1000 } })
const errors = []
page.on('pageerror', e => errors.push(e.stack ?? e.message))
try {
  await page.goto(base)
  await page.locator('input[type=file]').setInputFiles({
    name: 'ci-synthetic.pcap', mimeType: 'application/octet-stream', buffer: fixture(),
  })
  await page.locator('.task-context .st-completed').waitFor({ timeout: 60_000 })
  const tasks = await (await page.request.get(base + '/api/tasks')).json()
  const task = tasks.find(t => t.filename === 'ci-synthetic.pcap')
  assert.equal(task?.status, 'completed')
  assert.equal(task.packet_total, 2)
  const listing = await (await page.request.get(base + '/api/tasks/' + task.id + '/packets')).json()
  assert.equal(listing.total, 2)
  const flows = await (await page.request.get(base + '/api/tasks/' + task.id + '/flows')).json()
  assert.equal(flows.length, 1)
  assert.equal(flows[0].pkt_count, 2)
  assert.equal(flows[0].byte_count, 108)
  const first = listing.items[0]
  const detail = await (await page.request.get(base + '/api/tasks/' + task.id + '/packets/' + first.seq)).json()
  const tcp = detail.layers.find(l => l.name === 'TCP')
  assert.deepEqual(tcp.ranges.src_port, { offset: 34, length: 2 })
  assert.equal(detail.bytes_hex.slice(68, 72), '9c40')

  await page.locator('.topology-chart canvas').first().waitFor({ state: 'visible' })
  await page.getByRole('button', { name: '数据包检索' }).click()
  await page.locator('.packets tbody tr').first().click()
  await page.locator('.inspector details').filter({has: page.locator('summary').filter({hasText: /^TCP/})})
    .getByRole('button', {name: /src_port\s*40000/}).click()
  await page.locator('.selection-info').getByText('偏移 0x0022 · 2 字节').waitFor()
  assert.deepEqual(await page.locator('.hex-values .marked').allTextContents(), ['9c', '40'])
  assert.equal(await page.locator('.ascii .marked').count(), 2)
  await page.screenshot({ path: output + '/packet-inspector-desktop.png', fullPage: true })

  await page.setViewportSize({width: 420, height: 900})
  await page.screenshot({ path: output + '/packet-inspector-mobile.png', fullPage: true })
  assert.equal(await page.locator('.hex-values .marked').count(), 2)
  await page.getByRole('button', {name: '清除'}).click()
  assert.equal(await page.locator('.hex-values .marked').count(), 0)
  // Resize while overview is hidden, then activate it again and verify its graph.
  await page.getByRole('button', { name: '流量概览' }).click()
  await page.locator('.topology-chart canvas').first().waitFor({ state: 'visible' })
  await page.setViewportSize({width: 1600, height: 1000})
  await page.screenshot({ path: output + '/overview-desktop.png', fullPage: true })
  assert.deepEqual(errors, [], 'uncaught browser errors')
  console.log('PASS: upload, task completion, packet API, exact flow counters, field offset and hex/ASCII highlight')
} catch (error) {
  await page.screenshot({ path: output + '/failure.png', fullPage: true }).catch(() => {})
  throw error
} finally {
  await browser.close()
}
