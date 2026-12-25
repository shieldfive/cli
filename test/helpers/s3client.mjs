// A minimal S3 client: signs a request (header SigV4) and sends it.
import { createHash, createHmac } from 'node:crypto'
import { request } from 'undici'

const sha = (data) => createHash('sha256').update(data).digest('hex')
const encode = (text) => encodeURIComponent(text).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())

export function s3Client({ endpoint, accessKeyId, secretAccessKey }) {
  return async function send(method, path, { query = {}, headers = {}, body = '', payload = sha(body), date = new Date(), secret = secretAccessKey, id = accessKeyId, tamper, unsigned = {} } = {}) {
    const stamp = date.toISOString().replace(/[-:]|\.\d+/g, '')
    const day = stamp.slice(0, 8)
    const uri = path.split('/').map(encode).join('/')
    const search = Object.entries(query).map(([k, v]) => `${encode(k)}=${encode(v)}`).sort().join('&')
    const all = { ...headers, host: new URL(endpoint).host, 'x-amz-date': stamp, 'x-amz-content-sha256': payload }
    const names = Object.keys(all).map((n) => n.toLowerCase()).sort()
    const canonical = [method, uri, search, ...names.map((n) => `${n}:${String(all[n]).trim()}`), '', names.join(';'), payload].join('\n')
    const key = [day, 'us-east-1', 's3', 'aws4_request'].reduce((k, part) => createHmac('sha256', k).update(part).digest(), 'AWS4' + secret)
    const signature = createHmac('sha256', key).update(`AWS4-HMAC-SHA256\n${stamp}\n${day}/us-east-1/s3/aws4_request\n${sha(canonical)}`).digest('hex')
    const res = await request(`${endpoint}${uri}${search && '?' + search}`, {
      method, body: method === 'GET' || method === 'HEAD' ? undefined : tamper ?? body,
      headers: { ...all, ...unsigned, authorization: `AWS4-HMAC-SHA256 Credential=${id}/${day}/us-east-1/s3/aws4_request, SignedHeaders=${names.join(';')}, Signature=${signature}` },
    })
    const bytes = Buffer.from(await res.body.arrayBuffer())
    const text = bytes.toString()
    return { status: res.statusCode, headers: res.headers, bytes, text, code: /<Code>(.*?)<\/Code>/.exec(text)?.[1], message: /<Message>(.*?)<\/Message>/.exec(text)?.[1] }
  }
}

export const keysOf = ({ text }) => [...text.matchAll(/<Contents><Key>(.*?)<\/Key>/g)].map(([, key]) => key)
export const prefixesOf = ({ text }) => [...text.matchAll(/<CommonPrefixes><Prefix>(.*?)<\/Prefix>/g)].map(([, key]) => key)
