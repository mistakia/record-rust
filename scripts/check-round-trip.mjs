#!/usr/bin/env node
// The storage phase's round trip back to record-node: copy the fixture data
// directory, let the Rust storage library write to it (the round_trip test:
// a new library with an About name, a track entry and a label, plus Rust's
// own indexes in the directory), then start record-node 908a4fb on the copy
// and check that GET /api/tracks and GET /api/libraries serve the Rust
// writes, that the fixture's own tracks are still there, and that the peer id
// is unchanged. record-node reads only blocks, the datastore, identity.key,
// libraries.json and access-tokens.json from what Rust wrote: it rebuilds its
// own index.sqlite and pins.sqlite from the new heads at open.
//
// Usage: node scripts/check-round-trip.mjs (cargo on PATH: . scripts/rust-env.sh)
//   RECORD_NODE_DIR   record-node checkout at 908a4fb (default ../record-node)
// Prints one PASS or FAIL line per check and exits non-zero on any FAIL.

import { execFileSync, spawn } from 'node:child_process'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'

const RECORD_NODE_COMMIT = '908a4fb'
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const record_node_dir = resolve(process.env.RECORD_NODE_DIR ?? join(repo, '../record-node'))
const fixture_dir = join(repo, 'crates/record-node/tests/fixtures/data-dir')
const expected = JSON.parse(await readFile(join(repo, 'crates/record-node/tests/fixtures/data-dir.expected.json'), 'utf8'))

const head = execFileSync('git', ['-C', record_node_dir, 'rev-parse', '--short=7', 'HEAD'], { encoding: 'utf8' }).trim()
if (head !== RECORD_NODE_COMMIT) throw new Error(`record-node is at ${head}; the round trip runs ${RECORD_NODE_COMMIT}`)

const free_port = () => new Promise((resolve_port, reject) => {
  const server = createServer()
  server.once('error', reject)
  server.listen(0, '127.0.0.1', () => {
    const { port } = server.address()
    server.close(() => resolve_port(port))
  })
})

const work = await mkdtemp(join(tmpdir(), 'record-rust-round-trip-'))
const data_dir = join(work, 'data-dir')
const writes_path = join(work, 'writes.json')
const config_path = join(work, 'config.json')
let failed = 0
const check = (name, ok, detail = '') => {
  if (!ok) failed += 1
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail === '' ? '' : `: ${detail}`}`)
}

try {
  await cp(fixture_dir, data_dir, { recursive: true })
  execFileSync('cargo', ['test', '--manifest-path', join(repo, 'Cargo.toml'), '-p', 'record-node', '--test', 'round_trip', '--', '--exact', 'rust_writes_for_record_node'], {
    stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, RECORD_ROUND_TRIP_DIR: data_dir, RECORD_ROUND_TRIP_WRITES: writes_path }
  })
  const writes = JSON.parse(await readFile(writes_path, 'utf8'))
  console.log(`rust wrote: ${JSON.stringify(writes)}`)

  // The fixture's loopback-only network, so record-node reads the peer key.
  const network = {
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
  await writeFile(config_path, JSON.stringify({ network, announce: false }, null, 2))
  const port = await free_port()
  const base_url = `http://127.0.0.1:${port}/api`
  const child = spawn('node', [join(record_node_dir, 'dist/cli.js'), '--port', String(port), '--data-dir', data_dir, '--config', config_path], {
    stdio: ['ignore', 'inherit', 'pipe']
  })
  let stderr = ''
  child.stderr.on('data', (chunk) => {
    stderr += chunk
    process.stderr.write(chunk)
  })
  const exited = new Promise((resolve_exit) => child.once('exit', resolve_exit))
  const get = async (path) => {
    const response = await fetch(`${base_url}${path}`)
    const text = await response.text()
    if (!response.ok) throw new Error(`GET ${path}: ${response.status} ${text}`)
    return JSON.parse(text)
  }
  try {
    let settings
    for (let attempt = 0; ; attempt++) {
      try {
        settings = await get('/settings')
        break
      } catch (error) {
        if (attempt > 120 || child.exitCode !== null) throw error
        await delay(250)
      }
    }
    let tracks
    let libraries
    for (let attempt = 0; ; attempt++) {
      tracks = (await get('/tracks?limit=100')).items
      const listed = await get('/libraries')
      libraries = Array.isArray(listed) ? listed : listed.items
      if (tracks.some((track) => track.id === writes.track_id) || attempt > 120) break
      await delay(250)
    }
    console.log(`GET /api/tracks: ${JSON.stringify(tracks.map(({ id, title, library_addresses, tags }) => ({ id, title, library_addresses, tags })))}`)
    console.log(`GET /api/libraries: ${JSON.stringify(libraries.map(({ address, library_type, name, track_count, length }) => ({ address, library_type, name, track_count, length })))}`)

    check('peer id unchanged', settings.peer_id === expected.peer_id, settings.peer_id)
    const track = tracks.find((item) => item.id === writes.track_id)
    check('GET /api/tracks serves the Rust track', track !== undefined && track.title === writes.title, JSON.stringify(track?.title))
    check('the Rust track is in the Rust library', track?.library_addresses?.includes(writes.library_address) === true)
    check('the Rust label is on the Rust track', track?.tags?.some((tag) => tag.tag === writes.label && tag.library_address === writes.labels_library) === true, JSON.stringify(track?.tags))
    for (const fixture_track of expected.tracks) {
      const served = tracks.find((item) => item.id === fixture_track.id)
      check(`fixture track ${fixture_track.title} still served`, served?.title === fixture_track.title && JSON.stringify(served?.tags) === JSON.stringify(fixture_track.tags))
    }
    const library = libraries.find((item) => item.address === writes.library_address)
    check('GET /api/libraries serves the Rust library', library !== undefined && library.name === writes.library_name, JSON.stringify(library?.name))
    check('the Rust library counts its track', library?.track_count === 1 && library?.length === 2, `track_count ${library?.track_count}, length ${library?.length}`)
    for (const fixture_library of expected.libraries) {
      check(`fixture library ${fixture_library.library_type} ${fixture_library.name ?? ''} still served`, libraries.some((item) => item.address === fixture_library.address))
    }
    const warnings = stderr.split('\n').filter((line) => /failed|rejected|Warning/i.test(line) && !/ExperimentalWarning|--trace-warnings/.test(line))
    check('record-node warned about nothing it read', warnings.length === 0, warnings.join(' | '))
  } finally {
    child.kill('SIGTERM')
    await exited
  }
} finally {
  await rm(work, { recursive: true, force: true })
}
console.log(failed === 0 ? 'round trip: PASS' : `round trip: FAIL (${failed})`)
process.exit(failed === 0 ? 0 : 1)
