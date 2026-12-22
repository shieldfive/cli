// The release workflow keeps publish rights away from dependency code, and
// checks the tag before anything else. Both are checked here because a release
// cannot be rehearsed.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const workflow = readFileSync(
  join(root, '.github/workflows/release.yml'),
  'utf8',
).replace(/^\s*#.*$/gm, '')
const script = join(root, 'scripts/verify-release-tag.sh')

/** The text of one job. */
function job(name) {
  const body = workflow.split(new RegExp(`^  ${name}:$`, 'm'))[1] ?? ''
  return body.split(/^ {2}[a-z][\w-]*:$/m)[0]
}

test('only the publish job can request an OIDC token', () => {
  assert.equal(workflow.match(/^\s*id-token: write/gm)?.length, 1)
  assert.match(job('publish'), /id-token: write/)
  assert.doesNotMatch(workflow.split(/^jobs:$/m)[0], /write/)
})

test('the publish job installs no dependencies and checks the tarball', () => {
  const publish = job('publish')
  assert.doesNotMatch(publish, /actions\/checkout|npm ci|npm (run|test)|npx/)
  const check = publish.indexOf('sha256sum --check --strict')
  assert.ok(check > 0 && check < publish.indexOf('npm publish'))
  assert.match(publish, /SHA256: \$\{\{ needs\.build\.outputs\.sha256 \}\}/)
  assert.match(publish, /npm publish "\.\/release\/.*\.tgz" --provenance/)
})

test('the tag is verified before anything is installed', () => {
  assert.match(job('verify'), /verify-release-tag\.sh "\$TAG_REF"/)
  assert.doesNotMatch(job('verify'), /npm|npx/)
  assert.match(job('build'), /needs: verify/)
  assert.match(job('build'), /ref: \$\{\{ needs\.verify\.outputs\.commit \}\}/)
  assert.match(job('build'), /npm ci --ignore-scripts/)
  assert.doesNotMatch(workflow, /cache: npm/)
  assert.match(job('publish'), /needs: \[verify, build\]/)
})

test('a failing test stops the release, after the tarball is packed', () => {
  const build = job('build')
  assert.ok(build.indexOf('npm pack') < build.indexOf('npm test'))
  assert.doesNotMatch(build, /continue-on-error/)
})

const dir = mkdtempSync(join(tmpdir(), 'release-tag-'))
const work = join(dir, 'work')
const git = (...args) =>
  execFileSync('git', ['-C', work, ...args], { encoding: 'utf8' }).trim()

function commit(version) {
  writeFileSync(join(work, 'package.json'), JSON.stringify({ version }))
  git('add', '-A')
  git('commit', '-qm', version)
}

function verify(tag, env = {}) {
  const output = join(dir, 'output')
  writeFileSync(output, '')
  const run = spawnSync('bash', [script, tag], {
    cwd: work,
    encoding: 'utf8',
    env: {
      ...process.env,
      GITHUB_EVENT_NAME: '',
      GITHUB_OUTPUT: output,
      RELEASE_SIGNERS_FILE: join(dir, 'signers'),
      ...env,
    },
  })
  return {
    ok: run.status === 0,
    log: run.stderr,
    out: readFileSync(output, 'utf8'),
  }
}

before(() => {
  execFileSync('git', ['init', '-q', '--bare', join(dir, 'origin.git')])
  execFileSync('git', ['init', '-q', '-b', 'main', work])
  const key = join(dir, 'key')
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', key])
  writeFileSync(
    join(dir, 'signers'),
    `release ${readFileSync(`${key}.pub`, 'utf8')}`,
  )
  for (const [name, value] of Object.entries({
    'user.name': 'test',
    'user.email': 'test@example.com',
    'commit.gpgSign': 'false',
    'tag.gpgSign': 'false',
    'gpg.format': 'ssh',
    'user.signingKey': `${key}.pub`,
  }))
    git('config', name, value)
  git('remote', 'add', 'origin', join(dir, 'origin.git'))
  commit('1.0.0')
  git('tag', '-s', '-m', 'x', 'v1.0.0')
  git('tag', 'v1.0.0-light')
  git('tag', '-s', '-m', 'x', 'v9.9.9')
  commit('1.1.0-beta.2')
  git('tag', '-s', '-m', 'x', 'v1.1.0-beta.2')
  git('tag', '-a', '-m', 'x', 'v1.1.0-unsigned')
  git('push', '-q', 'origin', 'main')
  git('checkout', '-qb', 'side')
  commit('2.0.0')
  git('tag', '-s', '-m', 'x', 'v2.0.0')
  git('push', '-q', 'origin', '--tags')
})
after(() => rmSync(dir, { recursive: true, force: true }))

test('accepts a tag on main that matches package.json', () => {
  const stable = verify('v1.0.0')
  assert.ok(stable.ok, stable.log)
  assert.match(stable.out, /^version=1\.0\.0\nchannel=latest$/m)
  assert.match(
    stable.out,
    new RegExp(`^commit=${git('rev-parse', 'v1.0.0^{commit}')}$`, 'm'),
  )
  assert.match(verify('v1.1.0-beta.2').out, /^channel=beta$/m)
})

test('refuses other tags', () => {
  const refused = [
    ['v2.0.0', /not on main/],
    ['v9.9.9', /does not match package\.json/],
    ['v1.0.0-light', /not an annotated tag/],
    ['v3.0.0', /not found/],
    ['main', /Not a release tag/],
    ['v1.0.0;id', /Not a release tag/],
    ['v1.0.0$(id)', /Not a release tag/],
    ['v1.1.0-unsigned', /no valid release signature/],
  ]
  for (const [tag, reason] of refused) {
    const result = verify(tag)
    assert.equal(result.ok, false, tag)
    assert.match(result.log, reason, tag)
    assert.equal(result.out, '', tag)
  }
})

test('refuses a tag that moved after the run started', () => {
  const sha = git('rev-parse', 'v1.0.0^{commit}')
  assert.ok(verify('v1.0.0', { GITHUB_EVENT_NAME: 'push', GITHUB_SHA: sha }).ok)
  const moved = verify('v1.0.0', {
    GITHUB_EVENT_NAME: 'push',
    GITHUB_SHA: 'f'.repeat(40),
  })
  assert.match(moved.log, /moved/)
})
