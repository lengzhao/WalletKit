package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The browser exercises the embedded page. Authentication and HTTP responses
// are synthetic, so no wallet, chain or native payment credential is needed.
func TestChromeContractCancel(t *testing.T) {
	runChromePage(t, "PASS contract cancel and edit", `
token="test"
$('home').hidden=false
const calls=[]
let shows=0
const value="1.000000000000000001"
const payeeName="CALL deadbeef Write "+"ab".repeat(32)
const review=payeeName+"\nMax debit "+value+" GCK\nParameters [42]"
globalThis.fetch=async path=>{
 calls.push(path)
 return Response.json({id:"test",review,payment:{payeeName,total:{currency:"GCK",value},challenge:"AQ",credentialIds:["Ag"]}})
}
globalThis.PaymentRequest=class{
 async show(){shows++;throw new DOMException("cancel","AbortError")}
}
$('contract').value=JSON.stringify({Op:"CALL",Shard:1,Gas:123})
await $('previewContract').onclick()
if($('summary').textContent!==review)throw Error("review")
await $('confirm').onclick()
if(!$('confirm').disabled||!$('status').textContent.includes("已取消"))throw Error("abort")
await $('previewContract').onclick()
$('contract').value+=" "
await $('confirm').onclick()
if(shows===1&&calls.join()==="/prepare,/cancel,/prepare,/cancel"&&!$('summary').textContent)
 document.title="PASS contract cancel and edit"
`)
}

func TestChromeReceiptShard(t *testing.T) {
	runChromePage(t, "PASS receipt shard", `
token="test"
const id="ab".repeat(32), seen=[]
const success={receipt:{status:"success",fee:"1"}}
const edit=(field,value)=>{
 $(field).value=value
 $(field).dispatchEvent(new Event("input"))
 if($("result").textContent||!$("detailLink").hidden)throw Error("stale display")
}
globalThis.setTimeout=fn=>queueMicrotask(fn)
let release, started
const inFlight=new Promise(resolve=>started=resolve)
globalThis.fetch=async (path,opts)=>{
 if(path==="/balance")return Response.json({balance:"1"})
 const q=JSON.parse(opts.body)
 seen.push([q.id,q.shard])
 if(seen.length===1){
   $("receiptShard").value="3"
   return Response.json({status:"pending"})
 }
 if(seen.length===2){
   started()
   return new Promise(resolve=>release=()=>resolve(Response.json(success)))
 }
 return Response.json({receipt:{status:"revert",fee:"2"}})
}
$("tx").value=id
$("receiptShard").value="2"
const old=lookup(id,2,true)
await inFlight
edit("receiptShard","4")
await $("receipt").onclick()
const current=$("result").textContent
release()
await old
if(!current.includes("revert")||$("result").textContent!==current)throw Error("late response")
edit("tx","cd".repeat(32))
for(const bad of ["","0","-1","1.5","9007199254740992"]){
 edit("receiptShard",bad)
 await $("receipt").onclick()
}
if(JSON.stringify(seen)===JSON.stringify([[id,2],[id,2],[id,4]]))document.title="PASS receipt shard"
`)
}

func runChromePage(t *testing.T, title, script string) {
	t.Helper()
	chrome := os.Getenv("C1_TEST_CHROME")
	if chrome == "" {
		t.Skip("set C1_TEST_CHROME to Chrome executable")
	}
	html, _ := files.ReadFile("index.html")
	app, _ := files.ReadFile("app.mjs")
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.mjs" {
			w.Header().Set("Content-Type", "text/javascript")
			w.Write(app)
			fmt.Fprint(w, script)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write(html)
	}))
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, chrome, "--headless=new", "--user-data-dir="+t.TempDir(), "--no-first-run", "--disable-background-networking", "--dump-dom", "--virtual-time-budget=3000", h.URL).Output()
	if e != nil || !strings.Contains(string(out), "<title>"+title+"</title>") {
		t.Fatal("Chrome check failed", title, e)
	}
	t.Log(title)
}

func TestChromeRawSelection(t *testing.T) {
	runChromePage(t, "PASS raw selection", `
token="test"
const id="ab".repeat(32), target="cd".repeat(32)
const calls=[]
globalThis.fetch=async(path,opts)=>{
 if(path==="/balance")return Response.json({balance:"1"})
 if(path==="/receipt")return Response.json({localDeploy:true,receipt:{status:"success",fee:"1",contract:"contract_"+target}})
 calls.push(path)
 if(path==="/cancel")return Response.json({})
 const q=JSON.parse(opts.body).contract
 if(q.RawDeployID!==id||q.Target!==target||q.Shard!==1||q.Method!=="Relay")throw Error("selection")
 const payeeName="CALL deadbeef Relay "+target
 return Response.json({id:"test",review:payeeName+"\nMax debit 1 GCK\nDeploy "+id,payment:{payeeName,total:{currency:"GCK",value:"1"}}})
}
await lookup(id,1)
const draft=JSON.parse($("result").textContent.split("\n").at(-1))
$("contract").value=JSON.stringify({...draft,Gas:3000000,Method:"Relay",Params:["contract_"+"ef".repeat(32)]})
await $("previewContract").onclick()
if(!$("summary").textContent.includes(id))throw Error("review")
await $("cancel").onclick()
if(calls.join()==="/prepare,/cancel")document.title="PASS raw selection"
`)
}
