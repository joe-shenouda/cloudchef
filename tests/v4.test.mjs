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
  const sandbox = { document, console, setTimeout, clearTimeout, alert: () => {} }
  sandbox.window = sandbox
  sandbox.URL = { createObjectURL() { return 'blob:test' }, revokeObjectURL() {} }
  sandbox.Blob = class { constructor(parts) { this.parts = parts } }
  vm.createContext(sandbox)
  vm.runInContext(read('findings.js'), sandbox)
  return { sandbox, elements }
}

function runWorkerText(text) {
  const messages = []
  const sandbox = { console }
  sandbox.self = { postMessage(m) { messages.push(m) } }
  vm.createContext(sandbox)
  vm.runInContext(read('parser.worker.js'), sandbox)
  sandbox.self.onmessage({ data: { text } })
  const done = messages.find((m) => m.type === 'done')
  assert.ok(done, 'worker produced a done message')
  return done
}

function ingestInto(sandbox, records, label) {
  sandbox.allLogs = records
  sandbox.metrics = { total: records.length, actors: 1, ips: 1, risk: 0, topIps: [], topActors: [], topRisk: [] }
  sandbox.currentProvider = { label }
}

test('parser worker detects GCP audit, GuardDuty and VPC flow samples', () => {
  const gcp = runWorkerText(read('examples/gcp-audit-sample.json'))
  assert.equal(gcp.providerLabel, 'GCP Audit Log')
  assert.equal(gcp.providerKey, 'gcp_audit')
  assert.match(gcp.logs[0].__actor, /analyst@acme\.io/)
  const gd = runWorkerText(read('examples/aws-guardduty-sample.json'))
  assert.equal(gd.providerLabel, 'AWS GuardDuty')
  assert.match(gd.logs[0].__action, /SSHBruteForce/)
  const vpc = runWorkerText(read('examples/aws-vpc-flow-sample.json'))
  assert.equal(vpc.providerLabel, 'AWS VPC Flow Logs')
  assert.match(vpc.logs[0].__action, /^(REJECT|ACCEPT) /)
})

test('insider GCP demo produces findings with MITRE ATT&CK mappings in UI and report', () => {
  const { sandbox, elements } = loadFindings()
  const demo = sandbox.CloudChefFindings.demoRecordsInsider()
  assert.ok(demo.length >= 15)
  const done = runWorkerText(JSON.stringify(demo))
  ingestInto(sandbox, done.logs, 'GCP DEMO')
  sandbox.CloudChefFindings.analyze()
  assert.ok(Number(elements['findings-count'].textContent) >= 4)
  const list = elements['findings-list'].innerHTML
  assert.match(list, /MITRE ATT&CK/)
  assert.match(list, /T1530|T1098\.003|T1562\.008/)
  const report = sandbox.CloudChefFindings.buildCaseReport()
  assert.match(report, /Print \/ Save as PDF/)
  assert.match(report, /MITRE ATT&CK: T/)
  assert.match(report, /GCP DEMO/)
})

test('GuardDuty sample raises GuardDuty findings', () => {
  const { sandbox, elements } = loadFindings()
  const done = runWorkerText(read('examples/aws-guardduty-sample.json'))
  ingestInto(sandbox, done.logs, 'AWS GuardDuty')
  sandbox.CloudChefFindings.analyze()
  assert.match(elements['findings-list'].innerHTML, /GuardDuty: (CryptoMining|Exfiltration|UnauthorizedAccess)/)
  assert.match(elements['findings-list'].innerHTML, /T1496|T1530|T1110/)
})

test('VPC flow reject burst is detected', () => {
  const { sandbox, elements } = loadFindings()
  const records = []
  for (let i = 0; i < 12; i++) {
    records.push({ version: 2, account_id: '123', interface_id: 'eni-1', srcaddr: '198.51.100.44', dstaddr: '10.0.1.9', srcport: 50000 + i, dstport: 22, protocol: 6, packets: 1, bytes: 60, start: 1797386400 + i, end: 1797386410 + i, action: 'REJECT', log_status: 'OK' })
  }
  const done = runWorkerText(JSON.stringify(records))
  ingestInto(sandbox, done.logs, 'AWS VPC Flow Logs')
  sandbox.CloudChefFindings.analyze()
  assert.match(elements['findings-list'].innerHTML, /Rejected network traffic: 12 rejects from 198\.51\.100\.44/)
  assert.match(elements['findings-list'].innerHTML, /T1046/)
})
