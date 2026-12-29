package main

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"

	"github.com/lengzhao/GoChainKit/model/account"
	"github.com/lengzhao/WalletKit/chains/gochainkit"
)

// Mirrors the G07 shard account profile. Settlement always uses the on-chain window.
func publicationProfile() account.SourceConfig {
	return account.SourceConfig{Compiler: sha256.Sum256([]byte("gck/source/compiler/v1")), Runtime: sha256.Sum256([]byte("gck/source/runtime/v1")), BaseGas: 100, ByteGas: 2, StoreByteGas: 1, CompileGas: 500, MaxSourceBytes: 8192}
}

func (s *server) publicationStatus(r *http.Request, shard uint64, id string, receipt gochainkit.Receipt, out map[string]any) error {
	rec := receipt.Contract
	if rec == nil || rec.Status != account.StatusSuccess {
		return nil
	}
	a, e := gochainkit.ParseAddress(strings.TrimPrefix(rec.Contract, "contract_"))
	if e != nil {
		return e
	}
	c, e := s.gateway.Contract(r.Context(), shard, a, "")
	if e != nil {
		return remoteError("publication", shard, e)
	}
	if c.Meta.Transaction != id {
		return errors.New("publication transaction mismatch")
	}
	out["publication"] = c.Meta
	out["height"] = c.Height
	return nil
}
