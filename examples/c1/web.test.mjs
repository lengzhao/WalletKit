// Simulated DOM and authenticator, actual app,  HTTP and chain.
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
const base=process.argv[2]
const send=globalThis.fetch
const html=await (await send(base+'/')).text()
const els=Object.fromEntries([...html.matchAll(/id="(\w+)"/g)].map(m=>[m[1],{value:''}]))
globalThis.document={getElementById:id=>els[id],querySelectorAll:()=>Object.values(els)}
let options,payment,aborted=true
globalThis.fetch=async(path,init)=>{
  const body=JSON.parse(init.body)
  assert(!('password' in body || 'backup' in body))
  const res=await send(base+path,{...init,headers:{...init.headers,Origin:'http://localhost:18715'}})
  if(res.ok && ['/register','/login'].includes(path))options=(await res.clone().json()).options
  if(res.ok && path==='/prepare')payment=(await res.clone().json()).payment
  return res
}
async function virtual(path,body){
  const c=await (await fetch(path,{method:'POST',body:JSON.stringify(body)})).json()
  const dec=x=>Buffer.from(x,'base64url')
  c.rawId=dec(c.rawId)
  for(const k of ['clientDataJSON','attestationObject','authenticatorData','signature','userHandle']){
    if(c.response[k])c.response[k]=dec(c.response[k])
  }
  return c
}
navigator.credentials={create:()=>virtual('/virtual-create',options),get:()=>virtual('/virtual-get',options)}
globalThis.PaymentRequest=class {
  constructor([method],details){
    assert.equal(method.supportedMethods,'secure-payment-confirmation')
    assert.deepEqual(details.total.amount,payment.total)
    assert.equal(method.data.payeeName,payment.payeeName)
  }
  async show(){
    if(aborted)throw new DOMException('cancel','AbortError')
    return {details:await virtual('/virtual-assert',payment),complete:async()=>{}}
  }
}
let meta
globalThis.localStorage={getItem:()=>meta,setItem:(_,v)=>{meta=v}}
await import('./app.mjs')
async function click(id){
  await els[id].onclick()
  console.log(id,els.status.textContent)
}
await click('create')
const address=els.address.textContent
assert.match(address,/^[a-f0-9]{64}$/)
els.address.textContent=''
await import('./app.mjs?reload')
await click('restore')
assert.equal(els.address.textContent,address)
if(process.env.C1_WEB!=='1')process.exit(0)
await click('fund')
assert.ok(els.tx.value)
async function settle(expected){
  for(let i=0;i<45;i++){
    await new Promise(resolve=>setTimeout(resolve,1000))
    await click('refresh')
    if(els.balance.textContent==expected)return
  }
  assert.fail('balance mismatch')
}
await settle(10000)
els.to.value=randomBytes(32).toString('hex')
els.amount.value='123'
await click('prepare')
await click('confirm')
assert.match(els.status.textContent,/已取消/)
aborted=false
await click('prepare')
await click('confirm')
await settle(9876)
await click('receipt')
assert.match(els.result.textContent,/success/)
console.log('confirmed',els.tx.value)
