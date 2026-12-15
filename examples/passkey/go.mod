module github.com/lengzhao/WalletKit/examples/passkey

go 1.26.1

require (
	github.com/go-webauthn/webauthn v0.18.2
	github.com/lengzhao/WalletKit v0.0.0-20261214152021-e50b4439f22c
	github.com/lengzhao/WalletKit/chains/gochainkit v0.0.0-00010101000000-000000000000
)

require (
	github.com/fxamacker/cbor/v2 v2.9.4 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.3.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

require (
	github.com/lengzhao/GoChainKit v0.0.0-20261214141419-3e05f53d53b4
	github.com/lengzhao/pluginkit v0.2.1 // indirect
)

replace github.com/lengzhao/WalletKit => ../..

replace github.com/lengzhao/WalletKit/chains/gochainkit => ../../chains/gochainkit
