module github.com/servas-ai/brain-cli

go 1.24.13

require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/servas-ai/accessone/sdk/go v0.0.0
)

// SyncLogin Go SDK vendored from servas-ai/accessone sdk/go (see third_party/accessone-sdk/ORIGIN.md).
replace github.com/servas-ai/accessone/sdk/go => ./third_party/accessone-sdk
