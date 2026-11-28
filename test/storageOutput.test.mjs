import assert from 'node:assert/strict'
import test from 'node:test'

import { storageHost, storageOutput } from '../src/storageOutput.mjs'

test('storage error output hides all assigned hosts by default and strips legacy URL secrets', () => {
  const message = `upload failed at ${storageHost('custom.example:443')} or https://test.backblazeb2.com/path?token=private`
  assert.equal(storageOutput(message), 'upload failed at storage or storage')
  assert.equal(storageOutput(message, true), 'upload failed at custom.example:443 or test.backblazeb2.com')
  assert.equal(storageOutput(storageHost('[::1]:443')), 'storage')
})
