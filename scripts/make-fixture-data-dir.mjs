#!/usr/bin/env node
// Writes crates/record-node/tests/fixtures/data-dir: a small data directory
// written by the TypeScript reference node, which the Rust storage tests open
// and write back for record-node to read (the storage phase's round trip).
//
// The node runs on an empty directory with the conformance suite's loopback
// network (TCP on 127.0.0.1, no bootstrap, mDNS, DHT, UPnP, rendezvous or
// relay), so it writes its libp2p peer key but can reach no other node. It
// generates its own keys, so the fixture holds test keys only. It gets a second
// recordstore library, an About name, a profile, one imported track in each
// recordstore (the spec's chirp and a reversed copy, so the fingerprints and
// track ids differ), labels
// on both, and one access token. record-node must be the commit named in
// RECORD_NODE_FIXTURE_COMMIT: a different writer gives a different fixture.
// What record-node answered about the directory (peer id, identity, libraries,
// tracks, labels, token id) goes to data-dir.expected.json beside it, so the
// Rust tests compare against the writer rather than hand-copied values.
//
// Usage: node scripts/make-fixture-data-dir.mjs
//   RECORD_NODE_DIR   record-node checkout (default ../record-node), dependencies installed
//   RECORD_DOCS_DIR   record-docs checkout for the chirp (default ../record-docs)
//   ffmpeg 9.1 and fpcalc 1.6.2 are found with record-node's cli/fetch-toolchain.sh.

import { execFileSync, spawn } from 'node:child_process'
import { mkdtemp, readFile, rm, cp, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'

const RECORD_NODE_FIXTURE_COMMIT = '908a4fb'
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const record_node_dir = resolve(process.env.RECORD_NODE_DIR ?? join(repo, '../record-node'))
const record_docs_dir = resolve(process.env.RECORD_DOCS_DIR ?? join(repo, '../record-docs'))
const fixture_dir = join(repo, 'crates/record-node/tests/fixtures/data-dir')
const expected_path = join(repo, 'crates/record-node/tests/fixtures/data-dir.expected.json')

const head = execFileSync('git', ['-C', record_node_dir, 'rev-parse', '--short=7', 'HEAD'], { encoding: 'utf8' }).trim()
if (head !== RECORD_NODE_FIXTURE_COMMIT) {
  throw new Error(`record-node is at ${head}; the fixture is written by ${RECORD_NODE_FIXTURE_COMMIT}`)
}
const bin_dir = execFileSync('sh', [join(record_node_dir, 'cli/fetch-toolchain.sh')], { encoding: 'utf8' }).trim()
const ffmpeg_path = join(bin_dir, 'ffmpeg')
const fpcalc_path = join(bin_dir, 'fpcalc')

const free_port = () => new Promise((resolve_port, reject) => {
  const server = createServer()
  server.once('error', reject)
  server.listen(0, '127.0.0.1', () => {
    const { port } = server.address()
    server.close(() => resolve_port(port))
  })
})

const work = await mkdtemp(join(tmpdir(), 'record-rust-fixture-'))
const data_dir = join(work, 'data-dir')
const config_path = join(work, 'config.json')
const loopback_network = {
  mode: 'public',
  listen: ['/ip4/127.0.0.1/tcp/0'],
  announce_addresses: [],
  bootstrap: [],
  mdns: false,
  dht: false,
  upnp: false,
  mainline_rendezvous: false,
  relay_server: false
}
await writeFile(config_path, JSON.stringify({ network: loopback_network, announce: false, ffmpeg_path, fpcalc_path }, null, 2))

const run_node = (args) => execFileSync('node', [join(record_node_dir, 'dist/cli.js'), ...args], { encoding: 'utf8' })

const port = await free_port()
const base_url = `http://127.0.0.1:${port}/api`
const child = spawn('node', [join(record_node_dir, 'dist/cli.js'), '--port', String(port), '--data-dir', data_dir, '--config', config_path], {
  stdio: ['ignore', 'inherit', 'inherit']
})
let expected
const exited = new Promise((resolve_exit) => child.once('exit', resolve_exit))

const api = async (method, path, { json, form } = {}) => {
  const init = { method, headers: {} }
  if (json !== undefined) {
    init.headers['content-type'] = 'application/json'
    init.body = JSON.stringify(json)
  }
  if (form !== undefined) init.body = form
  const response = await fetch(`${base_url}${path}`, init)
  const text = await response.text()
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${text}`)
  return text === '' ? undefined : JSON.parse(text)
}

try {
  for (let attempt = 0; ; attempt++) {
    try {
      await api('GET', '/settings')
      break
    } catch (error) {
      if (attempt > 120) throw error
      await delay(250)
    }
  }

  const own = await api('GET', '/identity/libraries')
  const recordstore = own.find((library) => library.library_type === 'recordstore')
  const second_library = await api('POST', '/identity/libraries', { json: { name: 'Fixture Second' } })
  await api('POST', `/libraries/${encodeURIComponent(recordstore.address)}/about`, { json: { name: 'Fixture Library' } })
  await api('PUT', '/identity/profile', { json: { name: 'Fixture Identity' } })

  const chirp = join(record_docs_dir, 'spec/fixtures/audio/chirp-10s.flac')
  const reversed = join(work, 'chirp-reversed.flac')
  execFileSync(ffmpeg_path, ['-nostdin', '-loglevel', 'error', '-y', '-i', chirp, '-af', 'areverse', '-map_metadata', '-1', '-metadata', 'title=Fixture Reversed', '-metadata', 'artist=Fixture Artist', reversed])
  const tagged = join(work, 'chirp.flac')
  execFileSync(ffmpeg_path, ['-nostdin', '-loglevel', 'error', '-y', '-i', chirp, '-c', 'copy', '-metadata', 'title=Fixture Chirp', '-metadata', 'artist=Fixture Artist', tagged])

  for (const [path, library_address] of [[tagged, recordstore.address], [reversed, second_library.address]]) {
    const form = new FormData()
    form.append('library_address', library_address)
    form.append('files', new Blob([await readFile(path)]), path.split('/').pop())
    await api('POST', '/import/file', { form })
  }

  let tracks
  for (let attempt = 0; ; attempt++) {
    tracks = await api('GET', '/tracks?limit=100')
    if (tracks.items.length === 2) break
    if (attempt > 240) throw new Error(`import did not finish: ${JSON.stringify(tracks)}`)
    await delay(250)
  }
  const [first, second] = tracks.items.map((track) => track.id).sort()
  await api('PATCH', `/tracks/${first}/tags`, { json: { add: ['fixture', 'mix/a'] } })
  await api('PATCH', `/tracks/${second}/tags`, { json: { add: ['fixture'] } })

  const settings = await api('GET', '/settings')
  const identity = await api('GET', '/identity')
  const libraries = await api('GET', '/identity/libraries')
  const labels_library = libraries.find((library) => library.library_type === 'labels')
  const labels = await api('GET', `/libraries/${encodeURIComponent(labels_library.address)}/labels?limit=500`)
  const final_tracks = await api('GET', '/tracks?limit=100')
  expected = { record_node_commit: RECORD_NODE_FIXTURE_COMMIT, peer_id: settings.peer_id, identity, libraries, tracks: final_tracks.items, labels }
} finally {
  child.kill('SIGTERM')
  await exited
}

run_node(['token', 'issue', '--label', 'fixture', '--data-dir', data_dir])
expected.tokens = run_node(['token', 'list', '--data-dir', data_dir]).trim().split('\n').map((line) => {
  const [id, status, created_at, label] = line.split('\t')
  return { id, status, created_at, label }
})

await rm(fixture_dir, { recursive: true, force: true })
await cp(data_dir, fixture_dir, { recursive: true })
await writeFile(expected_path, JSON.stringify(expected, null, 2) + '\n')
await rm(work, { recursive: true, force: true })
console.log(fixture_dir)
