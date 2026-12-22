const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
function fixture(){
 const elements=new Map();
 function el(id){if(!elements.has(id))elements.set(id,{value:'0',textContent:'',children:[],replaceChildren(...a){this.children=a;this.textContent=''},append(...a){this.children.push(...a)},prepend(){},addEventListener(){},querySelector(){return el(id+'child')},querySelectorAll(){return []}});return elements.get(id)}
 const document={getElementById:el,querySelectorAll:()=>[],createElement:()=>({textContent:'',append(){}})};
 const ctx=vm.createContext({document,console,structuredClone,location:{origin:'http://localhost:8080'},navigator:{userAgent:'node test'},window:{},fetch:()=>{throw Error('unexpected network')}});
 const html=fs.readFileSync(__dirname+'/index.html','utf8');
 const script=html.match(/<script>([\s\S]*)<\/script>/)[1].replace(/refresh\(\)\.catch[^\n]*;\s*$/,'');
 vm.runInContext(script,ctx);
 return {ctx,el,run:s=>vm.runInContext(s,ctx)};
}
test('late account reply cannot replace newly selected shard',async()=>{
 const {ctx,el,run}=fixture();const replies=[];
 ctx.accountAPI=()=>new Promise(resolve=>replies.push(resolve));
 run('state={mode:"online"}; api=accountAPI');
 el('shard').value='0';const first=run('refreshAccount()');
 el('shard').value='1';const second=run('refreshAccount()');
 replies[1]({shard:1,balance:'2000',nonce:'19'});await second;
 replies[0]({shard:0,balance:'1000',nonce:'7'});await first;
 assert.match(el('accountState').textContent,/2000/);assert.doesNotMatch(el('accountState').textContent,/1000/);
});
test('unavailable selected shard clears successful account state',async()=>{
 const {ctx,el,run}=fixture();ctx.accountAPI=async()=>({shard:0,balance:'1234',nonce:'7'});run('state={mode:"online"};api=accountAPI');await run('refreshAccount()');
 ctx.accountAPI=async()=>{throw Error('node offline')};run('api=accountAPI');await run('refreshAccount()');
 assert.match(el('accountState').textContent,/node offline/);assert.doesNotMatch(el('accountState').textContent,/1234/);
});
test('switching shard invalidates prepared and active authorization',()=>{
 const {run}=fixture();run('beginOp("old");prepared={o:op};switchShard()');
 assert.equal(run('prepared'),null);assert.equal(run('op.name'),'切换执行分片');
});

function nativeFixture() {
 const f=fixture(); let resolveShow,rejectShow,finishes=0;
 f.ctx.atob=atob; f.ctx.btoa=btoa;
 f.ctx.PaymentRequest=class {async canMakePayment(){return true} show(){return new Promise((resolve,reject)=>{resolveShow=resolve;rejectShow=reject})}};
 f.ctx.noFinish=async()=>{finishes++;throw Error('unexpected finish')};
 f.el('to').value='b0'.repeat(32); f.el('amount').value='10';f.el('payeeTail').value='8';
 f.run('api=noFinish;const active=beginOp("SPC");active.status="已准备";var payment={o:active,input:txBody("spc"),b:{ceremony:"test"},r:{credentialIds:[],challenge:"AA",rpId:"localhost",instrument:{},total:{}},tamper:"0"}');
 return {...f,resolve:v=>resolveShow(v),reject:e=>rejectShow(e),finishes:()=>finishes};
}
test('closing native SPC dialog never calls finish or submit',async()=>{
 const f=nativeFixture();const pending=f.run('confirmSpc(payment)');await new Promise(setImmediate);
 f.reject(Object.assign(new Error('User closed the Payment Request UI.'),{name:'AbortError'}));
 await assert.rejects(pending,/User closed/);assert.equal(f.finishes(),0);
});
test('switching during native confirmation never submits stale approval',async()=>{
 const f=nativeFixture();const pending=f.run('confirmSpc(payment)');await new Promise(setImmediate);
 f.run('switchShard()');f.resolve({details:{},complete:async()=>{}});
 await assert.rejects(pending,/取代/);assert.equal(f.finishes(),0);
});

function fakeCredential() {return {id:'test',rawId:new Uint8Array(),type:'public-key',response:{clientDataJSON:new Uint8Array(),authenticatorData:new Uint8Array(),signature:new Uint8Array()}}}
test('payment complete failure preserves submitted ID and successful outcome',async()=>{
 const f=nativeFixture();f.ctx.finishAPI=async()=>({txID:'ab'.repeat(32),shard:1,submitted:true});f.run('api=finishAPI');
 const pending=f.run('confirmSpc(payment)');await new Promise(setImmediate);
 f.resolve({details:fakeCredential(),complete:async()=>{throw Error('dialog expired')}});
 const out=await pending;assert.equal(out.submitted,true);assert.equal(f.el('txID').value,'ab'.repeat(32));
});
test('lost finish response recovers transaction by ceremony and reports unknown',async()=>{
 const f=nativeFixture();f.ctx.finishAPI=async path=>{if(path.startsWith('/api/operation'))return {txID:'cd'.repeat(32),shard:0,submissionUnknown:true};throw Error('connection lost')};
 f.run('state={mode:"online"};api=finishAPI');const pending=f.run('confirmSpc(payment)');await new Promise(setImmediate);
 f.resolve({details:fakeCredential(),complete:async()=>{}});
 await assert.rejects(pending,/connection lost/);assert.equal(f.el('txID').value,'cd'.repeat(32));
 assert.match(f.run('errText({submissionUnknown:true})'),/未知/);
});
