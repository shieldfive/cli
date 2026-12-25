import assert from 'node:assert/strict'
import { test } from 'node:test'

import { readBody, verifyRequest } from '../src/s3/sigv4.mjs'

// The worked examples in the AWS documentation of Signature Version 4 for S3.
const keys = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', now: Date.UTC(2013, 4, 24) }
const request = (method, headers, body = []) => ({
  method, headers, headersDistinct: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [v]])),
  iterator: () => (async function* () { yield* body })(),
})
const credential = 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,'

test('accepts the AWS example of a signed GET, and nothing next to it', () => {
  const headers = {
    host: 'examplebucket.s3.amazonaws.com', range: 'bytes=0-9', 'x-amz-date': '20130524T000000Z',
    'x-amz-content-sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    authorization: `${credential}SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41`,
  }
  const at = { path: '/test.txt', query: new Map(), ...keys }
  verifyRequest(request('GET', headers), at)
  const refused = (h, over, s3Code) => assert.throws(() => verifyRequest(request('GET', h), { ...at, ...over }), { s3Code })
  refused(headers, { path: '/other.txt' }, 'SignatureDoesNotMatch')
  refused({ ...headers, range: 'bytes=0-99' }, {}, 'SignatureDoesNotMatch')
  refused(headers, { secretAccessKey: 'x' }, 'SignatureDoesNotMatch')
  refused(headers, { accessKeyId: 'AKIAIOSFODNN7EXAMPLF' }, 'InvalidAccessKeyId')
  refused(headers, { now: keys.now + 16 * 60_000 }, 'RequestTimeTooSkewed')
  refused({ ...headers, 'x-amz-copy-source': '/shieldfive/secret' }, {}, 'AccessDenied')
  refused({ ...headers, authorization: '' }, {}, 'AccessDenied')
  refused({ ...headers, authorization: 'Basic eDp5' }, {}, 'AuthorizationHeaderMalformed')
  refused(headers, { query: new Map([['X-Amz-Signature', 'x']]) }, 'AccessDenied')
})

test('reads the AWS example of a signed chunked upload, and refuses a changed chunk', async () => {
  const headers = {
    host: 's3.amazonaws.com', 'x-amz-date': '20130524T000000Z', 'x-amz-storage-class': 'REDUCED_REDUNDANCY',
    'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'content-encoding': 'aws-chunked',
    'x-amz-decoded-content-length': '66560', 'content-length': '66824',
    authorization: `${credential}SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9`,
  }
  const body = Buffer.concat([
    Buffer.from('10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n'), Buffer.alloc(65536, 'a'),
    Buffer.from('\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n'), Buffer.alloc(1024, 'a'),
    Buffer.from('\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n'),
  ])
  const read = async (bytes, step) => {
    const pieces = []
    for (let i = 0; i < bytes.length; i += step) pieces.push(bytes.subarray(i, i + step))
    const req = request('PUT', headers, pieces)
    const auth = verifyRequest(req, { path: '/examplebucket/chunkObject.txt', query: new Map(), ...keys })
    const out = []
    for await (const chunk of readBody(req, auth)) out.push(chunk)
    return Buffer.concat(out)
  }
  for (const step of [7, 1000, 100_000]) assert.deepEqual(await read(body, step), Buffer.alloc(66560, 'a'))
  const changed = Buffer.from(body)
  changed[70_00] = 0x62
  await assert.rejects(read(changed, 1000), { s3Code: 'SignatureDoesNotMatch' })
  await assert.rejects(read(body.subarray(0, 66_000), 1000), { s3Code: 'IncompleteBody' })
})
