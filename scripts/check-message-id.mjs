// Recompute gossipsub message ids with js-libp2p's own msgIdFnStrictSign and
// compare them to the ids the Rust peer computed, for every message in a file
// written by `record-interop export-message`.
//
//   node scripts/check-message-id.mjs <export.json>
//
// Loads @libp2p/gossipsub and @libp2p/peer-id from the sibling record-node
// checkout (RECORD_NODE_DIR overrides), so the check runs the exact versions
// record-node ships.

import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const script_dir = dirname(fileURLToPath(import.meta.url))
const record_node_dir = process.env.RECORD_NODE_DIR ?? resolve(script_dir, '../../record-node')
const load = (relative_path) => import(pathToFileURL(join(record_node_dir, 'node_modules', relative_path)).href)

const { msgIdFnStrictSign } = await load('@libp2p/gossipsub/dist/src/utils/msgIdFn.js')
const { peerIdFromString } = await load('@libp2p/peer-id/dist/src/index.js')

const export_path = process.argv[2]
if (export_path === undefined) {
  console.error('usage: node scripts/check-message-id.mjs <export.json>')
  process.exit(2)
}

const { messages } = JSON.parse(readFileSync(export_path, 'utf8'))
let all_match = messages.length > 0
for (const message of messages) {
  const from = peerIdFromString(message.from)
  const js_id = Buffer.from(msgIdFnStrictSign({ type: 'signed', from, sequenceNumber: BigInt(message.sequence_number) })).toString('hex')
  const match = js_id === message.rust_message_id_hex
  all_match &&= match
  console.error(`${message.origin}: from ${message.from} seqno ${message.sequence_number}`)
  console.error(`  js   ${js_id}`)
  console.error(`  rust ${message.rust_message_id_hex}`)
}
console.log(`${all_match ? 'PASS' : 'FAIL'} check-message-id: ${messages.length} messages, js and rust ids ${all_match ? 'match' : 'differ'}`)
process.exit(all_match ? 0 : 1)
