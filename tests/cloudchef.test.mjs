import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8')

function makeElement() {
  return {
    textContent: '', innerHTML: '', className: '', style: {}, value: '',
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false } },
    listeners: {},
    addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn) },
    dispatchEvent() {}, appendChild() {}, remove() {},
    querySelectorAll() { return [] }, setAttribute() {}, getAttribute() { return null }
  }
}

function loadFindings() {
  const elements = {}
  const document = {
    getElementById(id) { return elements[id] || (elements[id] = makeElement()) },
    createElement() { return makeElement() },
    body: { appendChild() {} }
  }
  const sandbox = { document, console, setTimeout, clearTimeout }
  sandbox.window = sandbox
  sandbox.URL = { createObjectURL() { return 'blob:test' }, revokeObjectURL() {} }
  sandbox.Blob = class { constructor(parts) { this.parts = parts } }
  sandbox.alert = () => {}
  vm.createContext(sandbox)
  vm.runInContext(read('findings.js'), sandbox)
  return { sandbox, elements }
}

function runWorker(text) {
  const messages = []
  const sandbox = { console }
  sandbox.self = { postMessage(m) { messages.push(m) } }
  vm.createContext(sandbox)
  vm.runInContext(read('parser.worker.js'), sandbox)
  sandbox.self.onmessage({ data: { text } })
  return messages
}

function normalize(records) {
  const messages = runWorker(JSON.stringify(records))
  const done = messages.find((m) => m.type === 'done')
  assert.ok(done, 'worker normalized the records')
  return done.logs
}

function ingestInto(sandbox, records, providerLabel = 'TEST') {
  sandbox.allLogs = records
  sandbox.metrics = { total: records.length, actors: 1, ips: 1, risk: 0, topIps: [], topActors: [], topRisk: [] }
  sandbox.currentProvider = { label: providerLabel }
}

test('demo scenario: the Demo button normalizes the records and renders findings', () => {
  const { sandbox, elements } = loadFindings()
  sandbox.cloudchefIngest = (records) => {
    const logs = normalize(records)
    ingestInto(sandbox, logs, 'DEMO SCENARIO')
    sandbox.CloudChefFindings.analyze()
  }
  const demoBtn = elements['demo-data-btn']
  assert.ok(demoBtn && demoBtn.listeners.click && demoBtn.listeners.click.length === 1, 'demo button handler registered')
  demoBtn.listeners.click[0]()
  const count = Number(elements['findings-count'].textContent)
  assert.ok(count >= 5, 'expected several findings, got ' + count)
  assert.match(elements['findings-score'].textContent, /Risk score \d+\/100/)
  assert.match(elements['findings-list'].innerHTML, /Root console login/)
  assert.match(elements['findings-list'].innerHTML, /finding-item sev-/)
})

test('benign records produce no findings', () => {
  const { sandbox, elements } = loadFindings()
  ingestInto(sandbox, [
    { __actor: 'alice', __ip: '10.0.0.5', __time: '2026-01-01 10:00:00', __action: 'GetObject', __ts: 1767261600000, __raw: {} }
  ])
  sandbox.CloudChefFindings.analyze()
  assert.equal(elements['findings-count'].textContent, '0')
  assert.match(elements['findings-list'].innerHTML, /No suspicious patterns/)
})

test('reset clears findings', () => {
  const { sandbox, elements } = loadFindings()
  const logs = normalize(sandbox.CloudChefFindings.demoRecords())
  ingestInto(sandbox, logs, 'DEMO')
  sandbox.CloudChefFindings.analyze()
  assert.ok(Number(elements['findings-count'].textContent) > 0)
  sandbox.CloudChefFindings.reset()
  assert.equal(elements['findings-count'].textContent, '0')
})

test('buildCaseReport returns a self-contained HTML report with findings and timeline rows', () => {
  const { sandbox } = loadFindings()
  const logs = normalize(sandbox.CloudChefFindings.demoRecords())
  ingestInto(sandbox, logs, 'DEMO SCENARIO')
  sandbox.CloudChefFindings.analyze()
  const html = sandbox.CloudChefFindings.buildCaseReport()
  assert.match(html, /<html/i)
  assert.match(html, /CloudChef Case Report/)
  assert.match(html, /Root console login/)
  assert.match(html, /DEMO SCENARIO/)
  assert.ok((html.match(/<tr>/g) || []).length >= logs.length + 1)
})

for (const [file, expected] of [
  ['examples/aws-cloudtrail-sample.json', /CloudTrail/i],
  ['examples/okta-system-log-sample.json', /Okta/i],
  ['examples/azure-activity-sample.json', /Azure/i]
]) {
  test('parser worker normalizes ' + file, () => {
    const messages = runWorker(read(file))
    const done = messages.find((m) => m.type === 'done')
    assert.ok(done, 'worker should post a done message')
    assert.match(done.providerLabel, expected)
    assert.ok(done.logs.length > 0)
    assert.equal(done.metrics.total, done.logs.length)
    assert.ok(done.logs[0].__time)
    assert.ok('__actor' in done.logs[0])
  })
}

test('parser worker unwraps Records envelopes and NDJSON', () => {
  const parsed = JSON.parse(read('examples/aws-cloudtrail-sample.json'))
  const records = parsed.Records.slice(0, 3)
  const wrapped = runWorker(read('examples/aws-cloudtrail-sample.json'))
  const done = wrapped.find((m) => m.type === 'done')
  assert.ok(done && done.logs.length === parsed.Records.length)
  const small = runWorker(JSON.stringify({ Records: records }))
  const doneSmall = small.find((m) => m.type === 'done')
  assert.ok(doneSmall && doneSmall.logs.length === 3)
  const ndjson = runWorker(records.map((r) => JSON.stringify(r)).join('\n'))
  const done2 = ndjson.find((m) => m.type === 'done')
  assert.ok(done2 && done2.logs.length === 3)
})

test('parser worker reports an error for invalid input', () => {
  const messages = runWorker('this is not json at all')
  assert.equal(messages[messages.length - 1].type, 'error')
})
