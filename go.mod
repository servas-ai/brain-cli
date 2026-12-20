module github.com/servas-ai/brain-cli

go 1.24.13

require (
	github.com/elastic/go-seccomp-bpf v1.6.0
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/landlock-lsm/go-landlock v0.7.0
	github.com/servas-ai/accessone/sdk/go v0.0.0
	golang.org/x/sys v0.40.0
)

require (
	golang.org/x/net v0.41.0 // indirect
	kernel.org/pub/linux/libs/security/libcap/psx v1.2.78 // indirect
)

// SyncLogin Go SDK vendored from servas-ai/accessone sdk/go (see third_party/accessone-sdk/ORIGIN.md).
replace github.com/servas-ai/accessone/sdk/go => ./third_party/accessone-sdk
