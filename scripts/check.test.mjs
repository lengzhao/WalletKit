import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'module check-'))
  t.after(() => rmSync(dir, {recursive:true, force:true}))
  for (const name of ['wallet/scripts','chain','work']) mkdirSync(join(dir,name), {recursive:true})
  for (const file of ['check.sh','modules.sh','check-combination.sh']) {
    copyFileSync(new URL(file,import.meta.url),join(dir,'wallet/scripts',file))
  }
  for (const [folder,name] of [['wallet','WalletKit'],['chain','GoChainKit']]) {
    writeFileSync(join(dir,folder,'go.mod'),'module github.com/lengzhao/'+name+'\n\ngo 1.23\n')
    writeFileSync(join(dir,folder,'fixture.go'),'package fixture\n')
  }
  const run = (...args) => spawnSync('bash',args,{cwd:dir,encoding:'utf8',
    env:{...process.env,GOWORK:join(dir,'absent.work'),GOPROXY:'off',TMPDIR:join(dir,'work')}})
  return {dir,run}
}

test('unknown modes and missing source paths fail before running checks', t => {
  const {run} = fixture(t)
  assert.equal(run('wallet/scripts/check.sh','statci').status,2)
  assert.equal(run('wallet/scripts/check-combination.sh','source').status,2)
})

test('released mode ignores inherited workspace and rejects nested local replacements', t => {
  const {dir,run} = fixture(t)
  const released = () => run('wallet/scripts/check-combination.sh','released')
  const ok = released()
  assert.equal(ok.status,0,ok.stderr)
  mkdirSync(join(dir,'wallet/example'))
  writeFileSync(join(dir,'wallet/example/go.mod'),'module example.org/app\n\nreplace (\n example.org/lib => ../lib\n)\n')
  const bad = released()
  assert.notEqual(bad.status,0)
  assert.match(bad.stderr,/local replace example.org\/lib/)
})

test('source failure removes the workspace and preserves manifests', t => {
  const {dir,run} = fixture(t)
  const mod = join(dir,'wallet/go.mod')
  const before = readFileSync(mod,'utf8')
  writeFileSync(join(dir,'chain/fixture.go'),'package fixture\nvar _ = missingSymbol\n')
  const result = run('wallet/scripts/check-combination.sh','source','chain')
  assert.notEqual(result.status,0)
  assert.match(result.stderr,/missingSymbol/)
  assert.deepEqual(readdirSync(join(dir,'work')),[])
  assert.equal(readFileSync(mod,'utf8'),before)
})
