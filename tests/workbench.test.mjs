import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8')

function loadWorkbench() {
  const sandbox = {
    Math, Number, String, Array, Object, Map, Set, JSON, RegExp, Date
  }
  sandbox.window = sandbox
  sandbox.globalThis = sandbox
  vm.createContext(sandbox)
  vm.runInContext(read('workbench.js'), sandbox)
  return sandbox.CloudChefWorkbench
}

test('extractIocs extracts external IPs, principals, ARNs, domains and defangs cleanly', () => {
  const wb = loadWorkbench()
  const logs = [
    {
      __actor: 'alice@acme.io',
      __ip: '203.0.113.66',
      __action: 'CreateAccessKey',
      userIdentity: { arn: 'arn:aws:iam::123456789012:user/alice' }
    },
    {
      __actor: 'svc-internal',
      __ip: '10.0.0.5',
      __action: 'GetObject'
    }
  ]
  const raw = wb.extractIocs(logs, { defang: false })
  assert.deepEqual([...raw.externalIps], ['203.0.113.66'])
  assert.deepEqual([...raw.ips], ['10.0.0.5', '203.0.113.66'])
  assert.deepEqual([...raw.domains], ['acme.io'])
  assert.deepEqual([...raw.arns], ['arn:aws:iam::123456789012:user/alice'])

  const defanged = wb.extractIocs(logs, { defang: true })
  assert.deepEqual([...defanged.externalIps], ['203[.]0[.]113[.]66'])
  assert.deepEqual([...defanged.domains], ['acme[.]io'])
})

test('buildEntityGraph and renderSvgGraph correlate Actor -> IP -> Action flows', () => {
  const wb = loadWorkbench()
  const logs = [
    { __actor: 'Root', __ip: '203.0.113.66', __action: 'StopLogging' },
    { __actor: 'Root', __ip: '203.0.113.66', __action: 'CreateAccessKey' },
    { __actor: 'jdoe', __ip: '198.51.100.23', __action: 'ConsoleLogin' }
  ]
  const graph = wb.buildEntityGraph(logs)
  assert.equal(graph.actors.length, 2)
  assert.equal(graph.ips.length, 2)
  assert.ok(graph.edges.length >= 4)

  const svg = wb.renderSvgGraph(graph)
  assert.ok(svg.startsWith('<svg '))
  assert.ok(svg.includes('StopLogging'))
  assert.ok(svg.includes('203.0.113.66'))
})

test('MITRE heatmap, ATT&CK Navigator JSON, Sigma YAML, and Sentinel KQL rule generators produce valid output', () => {
  const wb = loadWorkbench()
  const findings = [
    {
      severity: 'critical',
      title: 'Audit trail tampered with',
      count: 2,
      detail: 'Logging stopped.',
      query: 'actor:"Root"',
      mitre: [{ id: 'T1562.008', name: 'Impair Defenses: Disable Cloud Logs' }]
    }
  ]

  const matrix = wb.buildMitreMatrix(findings)
  assert.ok(matrix['Defense Evasion'])
  assert.equal(matrix['Defense Evasion'][0].id, 'T1562.008')

  const nav = wb.buildNavigatorLayer(findings, 'AWS CloudTrail')
  assert.equal(nav.domain, 'enterprise-attack')
  assert.equal(nav.techniques.length, 1)
  assert.equal(nav.techniques[0].techniqueID, 'T1562.008')
  assert.equal(nav.techniques[0].score, 100)

  const sigma = wb.generateSigmaRule(findings[0], 'AWS CloudTrail')
  assert.ok(sigma.includes('product: aws'))
  assert.ok(sigma.includes('service: cloudtrail'))
  assert.ok(sigma.includes('attack.t1562.008'))

  const kql = wb.generateKqlRule(findings[0], 'Entra ID Sign-In')
  assert.ok(kql.includes('SigninLogs'))
  assert.ok(kql.includes('T1562.008'))
})
