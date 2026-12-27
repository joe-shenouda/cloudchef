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

test('parser worker detects Entra ID Sign-In and findings detect AiTM token replay (T1528) and brute force', () => {
  const messages = runWorker(read('examples/entra-signin-sample.json'))
  const done = messages.find((m) => m.type === 'done')
  assert.ok(done)
  assert.equal(done.providerKey, 'entra_signin')
  assert.match(done.providerLabel, /Entra ID/i)

  const { sandbox, elements } = loadFindings()
  sandbox.allLogs = done.logs
  sandbox.metrics = done.metrics
  sandbox.currentProvider = { label: done.providerLabel }
  sandbox.CloudChefFindings.analyze()
  const html = elements['findings-list'].innerHTML
  assert.match(html, /Suspected AiTM \/ token replay sign-in/)
  assert.match(html, /T1528/)
  assert.match(html, /Brute force/)
})

test('parser worker detects M365 UAL and findings detect OAuth consent (T1550.001) and inbox rules (T1114.003)', () => {
  const messages = runWorker(read('examples/m365-ual-sample.json'))
  const done = messages.find((m) => m.type === 'done')
  assert.ok(done)
  assert.equal(done.providerKey, 'm365_ual')
  assert.match(done.providerLabel, /Microsoft 365/i)

  const { sandbox, elements } = loadFindings()
  sandbox.allLogs = done.logs
  sandbox.metrics = done.metrics
  sandbox.currentProvider = { label: done.providerLabel }
  sandbox.CloudChefFindings.analyze()
  const html = elements['findings-list'].innerHTML
  assert.match(html, /OAuth application consent abuse/)
  assert.match(html, /T1550\.001/)
  assert.match(html, /Suspicious inbox forwarding or hiding rule/)
  assert.match(html, /T1114\.003/)
})

test('deploy-dreamhost.py includes i18n.js and contains no personal DreamHost hostnames', () => {
  const src = read('tools/deploy-dreamhost.py')
  assert.match(src, /"i18n\.js"/)
  assert.doesNotMatch(src, /pdx1-shared-a1-25\.dreamhost\.com/)
  assert.doesNotMatch(src, /\/home\/shenouda\//)
})
