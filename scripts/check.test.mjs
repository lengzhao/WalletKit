import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'module check-'))
  t.after(() => rmSync(dir, {recursive:true, force:true}))
  for (const name of ['wallet/scripts','work']) mkdirSync(join(dir,name), {recursive:true})
  for (const file of ['check.sh','modules.sh']) {
    copyFileSync(new URL(file,import.meta.url),join(dir,'wallet/scripts',file))
  }
  writeFileSync(join(dir,'wallet/go.mod'),'module github.com/lengzhao/WalletKit\n\ngo 1.23\n')
  writeFileSync(join(dir,'wallet/fixture.go'),'package fixture\n')
  const run = (...args) => spawnSync('bash',args,{cwd:dir,encoding:'utf8',
    env:{...process.env,GOWORK:join(dir,'absent.work'),GOPROXY:'off',TMPDIR:join(dir,'work')}})
  return {dir,run}
}

test('unknown mode fails before running checks', t => {
  assert.equal(fixture(t).run('wallet/scripts/check.sh','statci').status,2)
})

test('reject local replacements, chain modules and hidden chain imports', t => {
  const {dir,run} = fixture(t)
  const check = () => run('wallet/scripts/modules.sh')
  assert.equal(check().status,0)
  const mod = join(dir,'wallet/go.mod')
  const base = 'module example.org/app\n'
  writeFileSync(mod,base+'replace (\n example.org/lib => ../lib\n)\n')
  assert.match(check().stderr,/local replace/)
  writeFileSync(mod,base+'require github.com/lengzhao/GoChainKit v0.7.0\n')
  assert.match(check().stderr,/chain or sibling module/)
  writeFileSync(mod,base)
  mkdirSync(join(dir,'wallet/testdata'))
  writeFileSync(join(dir,'wallet/testdata/demo.go'),'package demo\nimport _ "github.com/lengzhao/GoChainKit/core"\n')
  assert.match(check().stderr,/Chain adapters/)
  writeFileSync(join(dir,'wallet/testdata/go.mod'),base)
  assert.match(check().stderr,/nested module/)
})
