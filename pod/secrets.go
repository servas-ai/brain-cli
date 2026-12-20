package pod

import (
	"math"
	"regexp"
	"strings"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var secretRules = []secretRule{
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}`)},
	{"GitHub token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}`)},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"Slack webhook", regexp.MustCompile(`hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`)},
	{"API key (sk-)", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{32,}`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"URL with password", regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{6,}@[^\s/]+`)},
}

var assignRe = regexp.MustCompile(`(?i)\b(pass(word|wd)?|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|bearer)\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=_\-.]{16,})`)

// ScanSecrets returns one finding per rule hit as "type at line N". It never
// returns the secret itself.
func ScanSecrets(content string) []string {
	var out []string
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		for _, r := range secretRules {
			if r.re.MatchString(l) {
				out = append(out, r.name+" at line "+itoa(i+1))
			}
		}
		if m := assignRe.FindStringSubmatch(l); m != nil && looksRandom(m[3]) {
			out = append(out, "credential assignment ("+strings.ToLower(m[1])+") at line "+itoa(i+1))
		}
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// looksRandom: letters and digits mixed with enough entropy, so prose such as
// "token: see-the-vault-entry-name" is not a hit.
func looksRandom(s string) bool {
	var dig, up, low int
	freq := map[rune]int{}
	for _, c := range s {
		freq[c]++
		switch {
		case c >= '0' && c <= '9':
			dig++
		case c >= 'A' && c <= 'Z':
			up++
		case c >= 'a' && c <= 'z':
			low++
		}
	}
	if dig == 0 || up+low == 0 {
		return false
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h >= 3.5
}
