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
// Use the real browser's cookie handling for local HTTP (loopback is a
// potentially trustworthy origin). APIRequestContext has a different policy
// for Secure cookies on HTTP, so it cannot represent the browser session here.
async function browserAPI(target, path, method='GET') {
  return target.evaluate(async ({path, method}) => {
    const r = await fetch(path, {method})
    return {status:r.status, body:await r.json()}
  }, {path, method})
}
async function getJSON(target,path){
  const r=await browserAPI(target,path)
  assert.equal(r.status,200,JSON.stringify(r.body))
  return r.body
}
const errors = []
page.on('pageerror', e => errors.push(e.stack ?? e.message))
try {
  await page.goto(base)
  await page.getByRole('button',{name:'切换浅色主题'}).waitFor()
  await page.screenshot({path:output+'/login-desktop.png',fullPage:true,animations:'disabled'})
  await page.setViewportSize({width:420,height:900})
  await page.screenshot({path:output+'/login-mobile.png',fullPage:true,animations:'disabled'})
  await page.setViewportSize({width:1600,height:1000})
  await page.getByRole('button',{name:'切换浅色主题'}).click()
  assert.equal(await page.locator('html').getAttribute('data-theme'),'light')
  await page.reload()
  assert.equal(await page.locator('html').getAttribute('data-theme'),'light')
  await page.getByRole('button',{name:'切换深色主题'}).click()
  await page.getByRole('button', {name: '没有账号？注册'}).click()
  await page.getByLabel('用户名').fill('ci-test-user')
  await page.getByLabel('密码', {exact:true}).fill('ci-smoke-password-123')
  await page.getByLabel('确认密码').fill('ci-smoke-password-123')
  await page.getByRole('button', {name:'注册账号',exact:true}).click()
  await page.locator('input[type=file]').waitFor({state:'attached'})
  await page.screenshot({path:output+'/tasks-empty-desktop.png',fullPage:true})
  // Simulate a transient outage during task-status polling, while leaving the
  // upload and analysis pipeline entirely real.
  let failedStatusRequest = false
  const taskStatusRoute = url => /^\/api\/tasks\/[0-9a-f]{32}$/.test(url.pathname)
  await page.route(taskStatusRoute, async route => {
    if (!failedStatusRequest && route.request().method() === 'GET') {
      failedStatusRequest = true
      await route.fulfill({status:503,json:{error:'SHUTTING_DOWN',message:'Service restarting'}})
    } else await route.continue()
  })
  await page.locator('input[type=file]').setInputFiles({
    name: 'ci-synthetic.pcap', mimeType: 'application/octet-stream', buffer: fixture(),
  })
  await page.getByText('连接暂时中断，正在重试', {exact:true}).waitFor()
  await page.locator('.task-context .st-completed').waitFor({ timeout: 60_000 })
  await page.getByText('连接暂时中断，正在重试', {exact:true}).waitFor({state:'hidden'})
  assert.equal(failedStatusRequest,true)
  await page.unroute(taskStatusRoute)
  const tasks = await getJSON(page,'/api/tasks')
  const task = tasks.find(t => t.filename === 'ci-synthetic.pcap')
  assert.equal(task?.status, 'completed')
  assert.equal(task.packet_total, 2)
  const listing = await getJSON(page,'/api/tasks/' + task.id + '/packets')
  assert.equal(listing.total, 2)
  const flows = await getJSON(page,'/api/tasks/' + task.id + '/flows')
  assert.equal(flows.length, 1)
  assert.equal(flows[0].pkt_count, 2)
  assert.equal(flows[0].byte_count, 108)
  const first = listing.items[0]
  const detail = await getJSON(page,'/api/tasks/' + task.id + '/packets/' + first.seq)
  const tcp = detail.layers.find(l => l.name === 'TCP')
  assert.deepEqual(tcp.ranges.src_port, { offset: 34, length: 2 })
  assert.equal(detail.bytes_hex.slice(68, 72), '9c40')

  await page.locator('.topology-chart canvas').first().waitFor({ state: 'visible' })
  await page.getByRole('button',{name:'切换浅色主题'}).click()
  assert.equal(await page.locator('html').getAttribute('data-theme'),'light')
  await page.locator('.topology-chart canvas').first().waitFor({state:'visible'})
  await page.screenshot({path:output+'/overview-light.png',fullPage:true})
  await page.getByRole('button',{name:'切换深色主题'}).click()
  await page.getByRole('button', { name: '数据包检索' }).click()
  await page.locator('.packets tbody tr').first().click()
  await page.locator('.inspector details').filter({has: page.locator('summary').filter({hasText: /^TCP/})})
    .getByRole('button', {name: /src_port\s*40000/}).click()
  await page.locator('.selection-info').getByText('偏移 0x0022 · 2 字节').waitFor()
  assert.deepEqual(await page.locator('.hex-values .marked').allTextContents(), ['9c', '40'])
  assert.equal(await page.locator('.ascii .marked').count(), 2)
  await page.screenshot({ path: output + '/packet-inspector-desktop.png', fullPage: true })
  await page.getByRole('button',{name:'切换浅色主题'}).click()
  assert.equal(await page.locator('html').getAttribute('data-theme'),'light')
  await page.waitForFunction(() => {
    const field = document.querySelector('.field.selected')
    return field && getComputedStyle(field).backgroundColor === 'rgb(220, 233, 255)'
  }, undefined, { timeout: 5000 })
  assert.deepEqual(await page.locator('.hex-values .marked').allTextContents(), ['9c', '40'])
  await page.screenshot({ path: output + '/packet-inspector-light.png', fullPage:true })
  await page.getByRole('button',{name:'切换深色主题'}).click()

  await page.setViewportSize({width: 420, height: 900})
  await page.screenshot({ path: output + '/packet-inspector-mobile.png', fullPage: true })
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'packet mobile overflow')
  assert.equal(await page.locator('.hex-values .marked').count(), 2)
  await page.getByRole('button', {name: '清除'}).click()
  assert.equal(await page.locator('.hex-values .marked').count(), 0)
  // Resize while overview is hidden, then activate it again and verify its graph.
  await page.getByRole('button',{name:'展开导航'}).click()
  await page.getByRole('button', { name: '流量概览' }).click()
  await page.locator('.topology-chart canvas').first().waitFor({ state: 'visible' })
  await page.setViewportSize({width: 420, height: 900})
  await page.evaluate(()=>window.scrollTo(0,0))
  await page.screenshot({ path: output + '/overview-mobile.png', fullPage: true })
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'overview mobile overflow')
  await page.setViewportSize({width: 1600, height: 1000})
  await page.evaluate(()=>window.scrollTo(0,0))
  await page.screenshot({ path: output + '/overview-desktop.png', fullPage: true })
  // Cross-view filter, true server-side time window, flow sequence and exports.
  await page.locator('.protocol-legend').getByRole('button',{name:/TCP/}).click()
  await page.getByText('共 2 包',{exact:true}).waitFor()
  assert.equal(await page.locator('.packets tbody tr').count(),2)
  await page.getByRole('button',{name:/高级筛选/}).click()
  await page.getByLabel('开始时间 (s)').fill('0.5')
  await page.getByLabel('结束时间 (s)').fill('1.5')
  await page.getByRole('button',{name:'筛选',exact:true}).click()
  await page.getByText('共 1 包',{exact:true}).waitFor()
  assert.equal(await page.locator('.packets tbody tr').count(),1)
  await page.getByRole('button',{name:'会话分析',exact:true}).click()
  await page.locator('.flow-table tbody tr').first().click()
  await page.locator('.sequence-row').first().waitFor()
  assert.equal(await page.locator('.sequence-row').count(),2)
  await page.locator('.sequence-row').first().getByRole('button',{name:/TCP/}).click()
  await page.getByText('flags=SYN',{exact:true}).waitFor()
  await page.screenshot({path:output+'/flow-sequence-desktop.png',fullPage:true})
  await page.locator('.sequence-row').first().getByRole('button',{name:/#0/}).click()
  await page.locator('.inspector details').first().waitFor()
  assert.equal(await page.locator('.packets tbody tr').count(),2)
  await page.getByRole('button',{name:'安全告警',exact:true}).click()
  await page.getByText(/当前条件下无规则告警/).waitFor()
  // Isolated UI fixture for a rule alert: real two-frame capture remains
  // unchanged, while alert-detail rendering and navigation are exercised.
  const mockAlert={alert_id:42,rule_name:'CI evidence fixture',category:'reconnaissance',severity:'medium',first_ts_us:0,last_ts_us:1e6,event_count:2,entities:{source:first.src_ip},evidence:{packet_seqs:[first.seq],description:'Synthetic UI evidence fixture',stats:{count:2}}}
  const listRoute=url=>url.pathname==='/api/tasks/'+task.id+'/alerts'&&url.searchParams.get('severity')==='medium'
  const detailRoute=url=>url.pathname==='/api/tasks/'+task.id+'/alerts/42'
  await page.route(listRoute,r=>r.fulfill({json:{items:[mockAlert],total:1}}))
  await page.route(detailRoute,r=>r.fulfill({json:{alert:mockAlert,events:[{seq:first.seq,ts_offset_us:0,detail:{fixture:true}}],evidence_packets:[first]}}))
  await page.getByLabel('告警级别').selectOption('medium')
  await page.getByRole('button',{name:'CI evidence fixture'}).click()
  await page.locator('.evidence-table tbody tr').first().waitFor()
  await page.screenshot({path:output+'/alert-evidence-desktop.png',fullPage:true})
  await page.setViewportSize({width:390,height:844})
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'alerts mobile overflow')
  await page.evaluate(()=>window.scrollTo(0,0))
  await page.screenshot({path:output+'/alert-evidence-mobile.png',fullPage:true})
  await page.setViewportSize({width:1600,height:1000})
  await page.locator('.evidence-table tbody tr').first().getByRole('button',{name:'#'+first.seq}).first().click()
  await page.locator('.inspector details').first().waitFor()
  await page.unroute(listRoute)
  await page.unroute(detailRoute)
  await page.getByRole('button',{name:'分析报告',exact:true}).click()
  await page.getByRole('heading',{name:'PCAP 流量分析报告'}).waitFor()
  const report = await getJSON(page,'/api/tasks/'+task.id+'/report?format=json')
  assert.equal(report.overview.packet_total,2)
  const download = page.waitForEvent('download')
  await page.getByRole('button',{name:'下载 JSON 报告'}).click()
  assert.match((await download).suggestedFilename(),/\.json$/)
  const htmlDownload=page.waitForEvent('download')
  await page.getByRole('button',{name:'下载 HTML 报告'}).click()
  assert.match((await htmlDownload).suggestedFilename(),/\.html$/)
  await page.screenshot({path:output+'/report-desktop.png',fullPage:true})
  await page.emulateMedia({media:'print'})
  assert.equal(await page.locator('.sidebar').isVisible(),false)
  assert.equal(await page.locator('.report-document').isVisible(),true)
  await page.pdf({path:output+'/report-summary.pdf',format:'A4',printBackground:true})
  await page.emulateMedia({media:'screen'})
  await page.setViewportSize({width:390,height:844})
  const noOverflow=()=>page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)
  assert.equal(await noOverflow(),true,'report mobile page overflow')
  await page.screenshot({path:output+'/report-mobile.png',fullPage:true})
  await page.getByRole('button',{name:'展开导航'}).click()
  await page.getByRole('button',{name:'切换浅色主题'}).click()
  await page.getByRole('button',{name:'会话分析',exact:true}).click()
  assert.equal(await noOverflow(),true,'flow mobile page overflow')
  assert.equal(await page.locator('.sequence').evaluate(el=>el.scrollWidth<=el.clientWidth+1),true,'both sequence endpoints fit mobile')
  await page.screenshot({path:output+'/flow-mobile-light.png',fullPage:true})
  await page.setViewportSize({width:1600,height:1000})
  await page.getByRole('button',{name:'切换深色主题'}).click()
  await page.getByRole('button',{name:'分析任务',exact:true}).click()
  await page.getByRole('button',{name:'ci-synthetic.pcap'}).waitFor()
  await page.getByRole('textbox',{name:'搜索任务'}).fill('nonexistent')
  await page.getByText('没有匹配的任务，尝试调整筛选条件。').waitFor()
  await page.getByRole('textbox',{name:'搜索任务'}).clear()
  await page.screenshot({path:output+'/tasks-desktop.png',fullPage:true})
  await page.setViewportSize({width:390,height:844})
  assert.equal(await noOverflow(),true,'task mobile overflow')
  await page.screenshot({path:output+'/tasks-mobile.png',fullPage:true})
  await page.setViewportSize({width:1600,height:1000})
  await page.getByRole('button',{name:'收起或展开侧栏'}).click()
  assert.equal(await page.getByRole('button',{name:'收起或展开侧栏'}).getAttribute('aria-pressed'),'true')
  await page.getByRole('button',{name:'收起或展开侧栏'}).click()
  // A second browser context cannot see or access another account's capture.
  const other = await browser.newPage()
  await other.goto(base)
  assert.equal((await browserAPI(other,'/api/tasks')).status, 401)
  await other.getByRole('button', {name:'没有账号？注册'}).click()
  await other.getByLabel('用户名').fill('ci-other-user')
  await other.getByLabel('密码', {exact:true}).fill('ci-other-password-123')
  await other.getByLabel('确认密码').fill('ci-other-password-123')
  await other.getByRole('button', {name:'注册账号',exact:true}).click()
  await other.locator('input[type=file]').waitFor({state:'attached'})
  assert.deepEqual(await getJSON(other,'/api/tasks'), [])
  assert.equal((await browserAPI(other,'/api/tasks/' + task.id + '/report?format=json')).status, 404)
  assert.equal((await browserAPI(other,'/api/tasks/' + task.id,'DELETE')).status, 404)
  await other.close()
  await page.getByRole('button',{name:'修改密码',exact:true}).click()
  await page.getByLabel('当前密码').fill('ci-smoke-password-123')
  await page.getByLabel('新密码',{exact:true}).fill('ci-new-password-123')
  await page.getByLabel('确认新密码').fill('ci-new-password-123')
  await page.getByRole('button',{name:'保存新密码'}).click()
  await page.getByText('密码已修改，请使用新密码重新登录。').waitFor()
  // Two registrations, two automatic logins and a password change share
  // the native per-IP authentication bucket. Allow one token to refill.
  if (process.env.SMOKE_NATIVE_RATE_LIMIT === '1') await new Promise(r=>setTimeout(r,11000))
  await page.getByLabel('用户名').fill('ci-test-user')
  await page.getByLabel('密码',{exact:true}).fill('ci-smoke-password-123')
  const oldLogin = page.waitForResponse(r=>r.url().endsWith('/api/auth/login') && r.request().method()==='POST')
  await page.getByRole('button',{name:'登录',exact:true}).click()
  const oldResponse = await oldLogin
  assert.equal(oldResponse.status(),401,await oldResponse.text())
  await page.getByText('用户名或密码不正确',{exact:true}).waitFor()
  if (process.env.SMOKE_NATIVE_RATE_LIMIT === '1') await new Promise(r=>setTimeout(r,11000))
  await page.getByLabel('密码',{exact:true}).fill('ci-new-password-123')
  await page.getByRole('button',{name:'登录',exact:true}).click()
  await page.locator('input[type=file]').waitFor({state:'attached'})
  const ownTasks = await getJSON(page,'/api/tasks')
  assert.equal(ownTasks.find(t=>t.id===task.id)?.packet_total,2)
  assert.deepEqual(errors, [], 'uncaught browser errors')
  console.log('PASS: upload, task completion, packet API, exact flow counters, field offset and hex/ASCII highlight')
} catch (error) {
  await page.screenshot({ path: output + '/failure.png', fullPage: true }).catch(() => {})
  throw error
} finally {
  await browser.close()
}
