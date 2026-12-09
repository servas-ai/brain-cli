// Package accessone is the Go SDK for AccessOne tool servers (PEPs).
// Every operation calls Check with the service's own machine token, verifies the
// returned grant over the exact normalized operation, and consumes single-use
// authorization immediately before its first effect. The tool must durably
// deduplicate execution; a consume receipt is authorization, not an effect receipt.
package accessone
