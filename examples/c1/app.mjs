import {createVault,openVault} from './vault.mjs'
const $ = (id) => document.getElementById(id);
const b64u = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), c => c.charCodeAt(0)),
};
function creationOptions(o) {
  const pk = structuredClone(o.publicKey);
  pk.challenge = b64u.dec(pk.challenge);
  pk.user.id = b64u.dec(pk.user.id);
  (pk.excludeCredentials || []).forEach(c => c.id = b64u.dec(c.id));
  return { publicKey: pk };
}
function credentialJSON(c) {
  const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = b64u.enc(r.attestationObject);
    if (r.getTransports) out.response.transports = r.getTransports();
  } else {
    out.response.authenticatorData = b64u.enc(r.authenticatorData);
    out.response.signature = b64u.enc(r.signature);
    if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
  }
  out.clientExtensionResults = c.getClientExtensionResults ? c.getClientExtensionResults() : {};
  out.authenticatorAttachment = c.authenticatorAttachment || undefined;
  return out;
}
const bytes = s => Uint8Array.from(atob(s),c=>c.charCodeAt(0))
const show = (id,value) => $(id).textContent=value
let vault, pending, busy=false
async function api(op,body={}){
  const res=await fetch('/'+op,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:vault?.publicKey,...body})})
  if(!res.ok) throw Error(await res.text())
  return res.json()
}
function action(id,fn){
  $(id).onclick=async()=>{
    if(busy)return
    busy=true
    show('status','处理中…')
    document.querySelectorAll('input,textarea,button').forEach(x=>x.disabled=true)
    try{
      if(!vault && !['create','restore','receipt','lock'].includes(id))throw Error('请先解锁')
      show('status',await fn() || '已完成')
    }catch(e){show('status',e.name==='AbortError'?'已取消，未提交':e.message)}
    finally{
      busy=false
      document.querySelectorAll('input,textarea,button').forEach(x=>x.disabled=false)
      $('confirm').disabled=$('cancel').disabled=!pending
      $('create').disabled=$('restore').disabled=!!vault
    }
  }
}
for(const id of ['create','restore'])action(id,async()=>{
  const password=$('password').value
  $('password').value=''
  vault=await (id==='create'?createVault(password):openVault($('backup').value.trim(),password))
  $('backup').value=vault.backup
  const hash=await crypto.subtle.digest('SHA-256',bytes(vault.publicKey))
  show('address',Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join(''))
  return '已解锁，请保存加密备份'
})
action('download',()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([vault.backup],{type:'application/json'}))
  a.download='c1-'+$('address').textContent.slice(0,12)+'.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
})
action('lock',()=>location.reload())
action('refresh',async()=>{
  const b=await api('balance')
  show('balance',b.balance)
  show('network','Shard 1 · nonce '+b.nonce+' · '+b.at)
})
function submitted(a){
  $('tx').value=a.id
  show('result',JSON.stringify(a,null,2))
  return '网关状态 '+a.status+'，请稍后查回执和余额'
}
action('fund',async()=>submitted(await api('faucet')))
action('receipt',async()=>show('result',JSON.stringify(await api('receipt',{id:$('tx').value.trim()}),null,2)) && '已查询')
action('register',async()=>{
  const c=await api('challenge')
  const r=await api('register',{id:c.id,signature:await vault.sign(bytes(c.message))})
  const cred=await navigator.credentials.create(creationOptions(r.options))
  await api('registered',{id:r.id,credential:credentialJSON(cred)})
  return '已注册，实际支付能力以 SPC 确认为准'
})
function invalidate(){
  const old=pending
  pending=null
  $('confirm').disabled=$('cancel').disabled=true
  show('summary','')
  if(old)return api('cancel',{id:old.id}).catch(()=>{})
}
$('to').oninput=$('amount').oninput=invalidate
action('cancel',async()=>{await invalidate();return '已取消，未签名'})
action('prepare',async()=>{
  await invalidate()
  const to=$('to').value.trim(),amount=$('amount').value.trim()
  if(!/^[1-9][0-9]*$/.test(amount))throw Error('请输入正整数')
  const b=await api('prepare',{to,amount})
  if(b.payment.payeeName!==to||b.payment.total.value!==amount)throw Error('交易内容不一致')
  pending=b
  show('summary',b.chain+'\n收款 '+to+'\n转出 '+amount+' · 手续费 '+b.fee+' · nonce '+b.nonce)
  return '请核对后点击 SPC 确认。GCK 表示测试基础单位'
})
action('confirm',async()=>{
  const {id,payment:r}=pending
  pending=null
  let response, sent=false
  try{
    if($('to').value.trim()!==r.payeeName||$('amount').value.trim()!==r.total.value)throw Error('输入已改变')
    const data={credentialIds:r.credentialIds.map(b64u.dec),challenge:b64u.dec(r.challenge),rpId:r.rpId,instrument:r.instrument,timeout:r.timeout,payeeName:r.payeeName}
    const pr=new PaymentRequest([{supportedMethods:'secure-payment-confirmation',data}],{total:{label:'Total',amount:r.total}})
    response=await pr.show()
    const m=await api('approve',{id,credential:credentialJSON(response.details)})
    const signature=await vault.sign(bytes(m.message))
    sent=true
    const result=await api('submit',{id:m.id,signature})
    await response.complete('success').catch(()=>{})
    return submitted(result)
  }catch(e){
    if(response)await response.complete('fail').catch(()=>{})
    if(sent)throw Error('请先核对提交状态：'+e.message)
    await api('cancel',{id}).catch(()=>{})
    throw e
  }finally{show('summary','')}
})
