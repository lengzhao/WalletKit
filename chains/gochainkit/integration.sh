#!/bin/sh
# Exercise the wallet in the chain's two-shard worker fixture without editing it.
set -eu
: "${GCK_WORKER:?set local worker image ID}"
dir=$(go list -f '{{.Dir}}' github.com/lengzhao/GoChainKit/model/account)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Go forbids overlays under GOMODCACHE. Keep the pinned version and
# run the fixture in a temporary workspace without editing cached sources.
case "$dir" in
    "$(go env GOMODCACHE)"/*)
        chain=$(go list -m -f '{{.Dir}}' github.com/lengzhao/GoChainKit)
        cp -R "$chain" "$tmp/chain"
        chmod -R u+w "$tmp/chain"
        export GOWORK="$tmp/go.work"
        go work init . "$tmp/chain"
        dir="$tmp/chain/model/account"
        ;;
esac
python3 - "$dir/source_gateway_test.go" "$tmp" <<'PY'
import sys,json,pathlib
src=pathlib.Path(sys.argv[1])
tmp=pathlib.Path(sys.argv[2])
dest=tmp/'wallet_test.go'
marker='defer gw.Close()'
code=src.read_text().replace('import (','import (\n walletgw "github.com/lengzhao/WalletKit/chains/gochainkit/gateway"')
assert code.count(marker)==1
dest.write_text(code.replace(marker, marker+"""
 client:=walletgw.Gateway{Base:gw.URL,HTTP:gw.Client()}
 snapshot,e:=client.Contract(t.Context(),2,p.Address(),"")
 if e!=nil{t.Fatal(e)}
 value,receipt,e:=client.Query(t.Context(),snapshot,1000000,"Read")
 if e!=nil||value!="1"{t.Fatal(value,receipt,e)}
 t.Log("wallet view",snapshot.At,value)
 if _,e=client.Contract(t.Context(),2,p.Address(),"ff");e==nil{t.Fatal("unknown anchor")}
 pendingSnapshot,e:=client.Contract(t.Context(),1,p.Address(),"")
 if e!=nil||pendingSnapshot.Meta.Status!="Pending"{t.Fatal(pendingSnapshot,e)}
 if _,_,e=client.Query(t.Context(),pendingSnapshot,1000000,"Read");e==nil{t.Fatal("pending view")}
"""))
worker=src.with_name('source_worker_test.go')
target=tmp/'worker_test.go'
original=worker.read_text()
assert original.count('node.run(nil, node.sign(tx))')==1
target.write_text(original.replace('import (',"""import (
 wallet "github.com/lengzhao/WalletKit/chains/gochainkit"
 walletks "github.com/lengzhao/WalletKit/chains/gochainkit/keystore"
 suite "github.com/lengzhao/GoChainKit/keystore/ed25519"
 "encoding/base64"
 """).replace('node.run(nil, node.sign(tx))',"""
 { payer:=suite.Key(node.key)
 platform:=&wallet.Platform{Platform:fmt.Sprintf("%x",xPlatform),Shards:[]wallet.Shard{{ID:2,Network:"fixture",Chain:fmt.Sprintf("%x",[]byte(node.engine.Chain()))}}}
 owner,err:=walletks.Account(ctx,platform,payer);if err!=nil{t.Fatal(err)}
 node.nonce++
 intent,err:=platform.BuildPublish(2,node.nonce,p.Source,*cfg);if err!=nil{t.Fatal(err)}
 signed,err:=walletks.SignContract(ctx,wallet.Adapter{P:platform},owner,&intent,nil,walletks.Signer{S:payer},func(context.Context,string)error{return nil});if err!=nil{t.Fatal(err)}
 data,err:=base64.StdEncoding.DecodeString(signed.Data);if err!=nil{t.Fatal(err)}
 admitted,err:=node.engine.DecodeTransaction(data);if err!=nil{t.Fatal(err)}
 node.run(nil,admitted)
 t.Log("wallet publish",signed.ID,intent.Fee) }
 """))
(tmp/'overlay.json').write_text(json.dumps({'Replace':{str(src):str(dest),str(worker):str(target)}}))
PY
go test -overlay="$tmp/overlay.json" -count=1 -v -run '^TestSourceWorker$/^0$' github.com/lengzhao/GoChainKit/model/account
