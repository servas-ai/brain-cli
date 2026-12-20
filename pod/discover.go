package pod

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// CellInfo is one repo of the installation with the topic brain-cell.
type CellInfo struct {
	Name     string // directory name: workspaces/<Name> (same as `brain sync`: repo name)
	FullName string // owner/name
}

// Discoverer lists the cells; tests use a fake.
type Discoverer interface {
	Cells(ctx context.Context, mainRepo string) ([]CellInfo, error)
}

const cellTopic = "brain-cell"

// GitHubDiscoverer lists the installation's repositories through the GitHub API
// with the installation token (GET /installation/repositories).
type GitHubDiscoverer struct {
	APIBase string
	Tokens  *TokenProvider
	HTTP    *http.Client
}

func (d *GitHubDiscoverer) Cells(ctx context.Context, mainRepo string) ([]CellInfo, error) {
	var out []CellInfo
	for page := 1; page <= 20; page++ {
		tok, err := d.Tokens.Get(ctx)
		if err != nil {
			return nil, err
		}
		u := fmt.Sprintf("%s/installation/repositories?per_page=100&page=%d", d.APIBase, page)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		res, err := d.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("GitHub repository list answered %d", res.StatusCode)
		}
		var list struct {
			Repositories []struct {
				Name     string   `json:"name"`
				FullName string   `json:"full_name"`
				Topics   []string `json:"topics"`
				Archived bool     `json:"archived"`
			} `json:"repositories"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("GitHub repository list is not JSON")
		}
		for _, r := range list.Repositories {
			if strings.EqualFold(r.FullName, mainRepo) || !hasTopic(r.Topics, cellTopic) {
				continue
			}
			out = append(out, CellInfo{Name: r.Name, FullName: r.FullName})
		}
		if len(list.Repositories) < 100 {
			break
		}
	}
	return out, nil
}

func hasTopic(ts []string, t string) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}

func validSlug(s string) bool {
	return s != "" && !strings.ContainsAny(s, `/\`) && !strings.HasPrefix(s, ".") && s != "personal"
}
