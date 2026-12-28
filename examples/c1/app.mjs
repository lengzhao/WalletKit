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
const show = (id,value) => $(id).textContent=value
let token, pending, busy=false
async function api(op,body={},contractJSON){
  const res=await fetch('/'+op,{method:'POST',headers:{'Content-Type':'application/json'},body:contractJSON===undefined?JSON.stringify({token,...body}):`{"token":${JSON.stringify(token)},"contract":${contractJSON}}`})
  if(!res.ok) throw Error(await res.text())
  return res.json()
}
function action(id,fn){
  $(id).onclick=async()=>{
    if(busy)return
    busy=true
    if(browser)$('status').classList.remove('error')
    show('status','处理中…')
    document.querySelectorAll('input,textarea,button').forEach(x=>x.disabled=true)
    try{
      if(!token && !['create','restore','receipt','lock'].includes(id))throw Error('请先解锁')
      show('status',await fn() || '已完成')
    }catch(e){
      const errors={
        'invalid recipient':'请检查收款地址。',
        'insufficient balance including fee':'余额不足，请预留手续费或先领取测试币。',
        'rate limited: 10s global, 60s per address':'领取过于频繁，请稍后重试。同一地址需间隔 60 秒。'
      }
      if(browser){
        $('status').classList.add('error')
      }
      show('status',
        ['AbortError','NotAllowedError'].includes(e.name)?'已取消或超时，未提交':
        e.name==='NotSupportedError'?'当前环境不支持设备支付，请使用支持 SPC 的浏览器。':errors[e.message]||e.message)
    }
    finally{
      busy=false
      document.querySelectorAll('input,textarea,button').forEach(x=>x.disabled=false)
      $('confirm').disabled=$('cancel').disabled=!pending
      $('create').disabled=$('restore').disabled=!!token
      if(browser)stage()
    }
  }
}

const storageKey='c1.native.v1'
const saved=localStorage.getItem(storageKey)
$('create').hidden=!!saved
$('restore').hidden=!saved
if(saved)show('intro','欢迎回来')
const unsupported='当前环境不支持安全支付确认（SPC），无法转账。'
if(!globalThis.PaymentRequest)show('status',unsupported)
for(const id of ['create','restore'])action(id,async()=>{
  if(!navigator.credentials)throw Error('当前浏览器不支持 Passkey')
  let user
  if(id==='create'){
    if(localStorage.getItem(storageKey))throw Error('已有钱包，请刷新')
    const r=await api('register')
    const c=await navigator.credentials.create(creationOptions(r.options))
    user=await api('registered',{id:r.id,credential:credentialJSON(c)})
    localStorage.setItem(storageKey,JSON.stringify(user.meta))
  }else{
    const r=await api('login',{meta:JSON.parse(saved)})
    const pk=r.options.publicKey
    pk.challenge=b64u.dec(pk.challenge)
    for(const c of pk.allowCredentials)c.id=b64u.dec(c.id)
    const c=await navigator.credentials.get({publicKey:pk})
    user=await api('unlock',{id:r.id,credential:credentialJSON(c)})
  }
  token=user.token
  show('address',user.address)
  if(browser)$('historyLink').href='#explorer/address/'+user.address
  $('entry').hidden=true
  $('home').hidden=false
  const balance=await refresh().catch(()=>null)
  if(browser)panel(balance==='0'?'fund':'send')
  if(!globalThis.PaymentRequest)return unsupported
  return balance===null?'钱包已解锁，余额暂不可用，请刷新余额。':'钱包已解锁'
})
action('lock',()=>location.reload())
action('refresh',async()=>{await refresh();return '余额已更新'})
function submitted(a,shard=1){
  $('receiptShard').value=String(shard)
  $('tx').value=a.id
  if(browser){
    panel('tx')
    show('result','正在查询链上回执…')
    void lookup(a.id,shard,true)
    return '已提交，可在下方查看回执。'
  }
  show('result',JSON.stringify(a,null,2))
  return '网关状态 '+a.status+'，请稍后查回执和余额'
}
action('fund',async()=>submitted(await api('faucet')))
action('receipt',()=>{
  const raw=$('receiptShard').value.trim()
  if(!/^[1-9]\d*$/.test(raw)||!Number.isSafeInteger(Number(raw)))throw Error('请输入有效的正整数片号')
  return lookup($('tx').value.trim(),Number(raw))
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
export function coins(raw){
  if(typeof raw!=='string'||!/^\d+$/.test(raw))throw Error('无效的最小单位金额')
  const digits=raw.padStart(19,'0')
  const fraction=digits.slice(-18).replace(/0+$/,'')
  return digits.slice(0,-18)+(fraction?'.'+fraction:'')
}
export function units(value){
  if(!/^\d+(?:\.\d{1,18})?$/.test(value))throw Error('请输入正十进制 GCK 金额，最多 18 位小数')
  const [whole,frac='']=value.split('.')
  const n=BigInt(whole+frac.padEnd(18,'0'))
  if(n===0n||n>=(1n<<128n))throw Error('金额必须大于零且在 uint128 范围内')
  return n
}
action('prepare',async()=>{
  await invalidate()
  const to=$('to').value.trim(),raw=units($('amount').value),amount=coins(String(raw))
  if(!/^[a-f0-9]{64}$/.test(to))throw Error('收款地址应为 64 位小写十六进制字符')
  const b=await api('prepare',{to,amount})
  if(b.payment.payeeName!==to||b.payment.total.currency!=='GCK'||b.payment.total.value!==amount)throw Error('交易内容不一致')
  pending=b
  show('summary',`收款地址
${to}

转账金额　${amount} GCK
手续费　　${coins(b.fee)} GCK
合计扣除　${coins(String(raw+BigInt(b.fee)))} GCK

根片 1 · nonce ${b.nonce}
${b.chain}`)
  return '请核对后点击 SPC 确认。若弹窗金额或费用显示不完整，请取消。'
})
$('contract').oninput=invalidate
action('previewContract',async()=>{
  await invalidate()
  const draft=$('contract').value
  const input=JSON.parse(draft,(_,v)=>{
    if(typeof v==='number'&&!Number.isSafeInteger(v))throw Error('大整数及小数请用字符串')
    return v
  })
  if(!Number.isSafeInteger(input.Shard)||input.Shard<=0||!Number.isSafeInteger(input.Gas)||input.Gas<=0)
    throw Error('无效片号或 Gas')
  const b=await api('prepare',{},draft)
  const r=b.payment
  try{
    if(!b.review || !b.review.startsWith(r.payeeName+'\n') ||
      !r.payeeName.startsWith(input.Op+' ') || r.total.currency!=='GCK' ||
      coins(String(units(r.total.value)))!==r.total.value ||
      !b.review.includes('\nMax debit '+r.total.value+' GCK\n'))throw Error('合约金额或展示不一致')
  }catch(e){await api('cancel',{id:b.id});throw e}
  pending={...b,draft,shard:input.Shard}
  show('summary',b.review)
  return '请核对全部参数、核对码及扣款上限。显示不完整请取消。'
})
action('confirm',async()=>{
  const {id,payment:r,draft,shard=1}=pending
  pending=null
  let response, sent=false
  try{
    if(!globalThis.PaymentRequest)throw Error(unsupported)
    if(draft!==undefined ? $('contract').value!==draft : $('to').value.trim()!==r.payeeName||coins(String(units($('amount').value)))!==r.total.value)throw Error('输入已改变')
    const data={credentialIds:r.credentialIds.map(b64u.dec),challenge:b64u.dec(r.challenge),rpId:r.rpId,instrument:r.instrument,timeout:r.timeout,payeeName:r.payeeName}
    const pr=new PaymentRequest([{supportedMethods:'secure-payment-confirmation',data}],{total:{label:'Total',amount:r.total}})
    if(pr.canMakePayment && !await pr.canMakePayment())throw Error(unsupported)
    response=await pr.show()
    const credential=credentialJSON(response.details)
    sent=true
    const result=await api('submit',{id,credential})
    await response.complete('success').catch(()=>{})
    return submitted(result,shard)
  }catch(e){
    if(response)await response.complete('fail').catch(()=>{})
    if(sent)throw Error('请先核对提交状态：'+e.message)
    await api('cancel',{id}).catch(()=>{})
    throw e
  }finally{show('summary','')}
})

const browser=typeof window!=='undefined'
function select(ids,current){
  for(const id of ids){
    const button=$(id+'Tab')
    button.classList.toggle('selected',id===current)
    button.setAttribute('aria-pressed',String(id===current))
  }
}
function panel(tab){
  select(['send','fund','tx'],tab)
  for(const id of ['send','fund','tx'])$(id+'Box').hidden=id!==tab
  show('status','')
}
function stage(){
  $('edit').hidden=!!pending
  $('review').hidden=!pending
  if(browser)for(const id of ['fundTab','txTab','fund'])$(id).disabled=!!pending
}
async function refresh(){
  const b=await api('balance')
  show('balance',coins(b.balance))
  show('network','Shard 1 · nonce '+b.nonce+' · '+b.at)
  return b.balance
}
let version=0
async function lookup(id,shard,auto=false){
  const v=++version
  if(!/^[0-9a-f]{64}$/i.test(id))throw Error('请输入完整的 64 位交易 ID')

  if(browser){
    $('detailLink').href='#explorer/tx/'+id
    $('detailLink').hidden=shard!==1
  }
  for(let n=0;n<(auto?30:1);n++){
    if(auto)await new Promise(resolve=>setTimeout(resolve,2000))
    if(version!==v)return
    let r
    try{r=await api('receipt',{id,shard})}
    catch(e){
      if(version!==v)return
      if(auto&&n<29)continue
      show('result','暂时查不到回执，请稍后再查。')
      if(!auto)throw Error('请核对交易 ID，刚提交的交易可能还在等待打包。')
      return
    }
    if(version!==v)return
    if(r.receipt){
      const a=r.receipt
      const local=r.localDeploy && a.status==='success' && /^contract_[0-9a-f]{64}$/.test(a.contract)
      const hint=local?'\n复制到合约请求，填写方法、参数和 Gas 后核对：\n'+JSON.stringify({
        Shard:shard,Op:'CALL',RawDeployID:id.toLowerCase(),Target:a.contract.slice(9),Method:'',Params:[],Gas:0
      }):''
      show('result',(a.status==='success'?'执行成功':'执行状态 · '+a.status)+'\n手续费  '+coins(a.fee)+' GCK'+hint)
      if(token)await refresh().catch(()=>show('balance','—'))
      return
    }
    show('result','等待链上确认，请稍后再查。')
  }
}
if(browser){
  for(const t of ['send','fund','tx'])$(t+'Tab').onclick=()=>panel(t)
  $('tx').oninput=$('receiptShard').oninput=()=>{version++;$('detailLink').hidden=true;show('result','')}
  action('copy',async()=>{await navigator.clipboard.writeText($('address').textContent);return '已复制收款地址'})
}

// Only the public route crosses origins. Keep wallet state in this document.
if(browser){
  const origin='http://localhost:18727'
  const frame=$('chain')
  const valid=path=>typeof path==='string' && /^\/(?:tx\/[a-f0-9]{64}|address\/[a-f0-9]{64}|block\/[a-f0-9]+|search\?q=[^#]*)?$/i.test(path)
  function route(){
    const path=location.hash.startsWith('#explorer/')?location.hash.slice(9):''
    frame.hidden=!valid(path)
    $('wallet').hidden=!frame.hidden
    if(!frame.hidden)frame.src=origin+path
  }
  window.addEventListener('message',event=>{
    if(event.origin===origin && event.source===frame.contentWindow && !frame.hidden && valid(event.data)){
      history.replaceState(null,'','#explorer'+event.data)
    }
  })
  window.addEventListener('hashchange',route)
  route()
}
