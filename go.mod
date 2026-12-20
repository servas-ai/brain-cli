module github.com/servas-ai/brain-cli

go 1.25.0

require (
	github.com/elastic/go-seccomp-bpf v1.6.0
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/landlock-lsm/go-landlock v0.7.0
	github.com/modelcontextprotocol/go-sdk v1.9.1
	github.com/servas-ai/accessone/sdk/go v0.0.0
	golang.org/x/sys v0.41.0
	k8s.io/api v0.34.2
	k8s.io/apimachinery v0.34.2
	k8s.io/client-go v0.34.2
)

// SyncLogin Go SDK vendored from servas-ai/accessone sdk/go (see third_party/accessone-sdk/ORIGIN.md).
replace github.com/servas-ai/accessone/sdk/go => ./third_party/accessone-sdk
