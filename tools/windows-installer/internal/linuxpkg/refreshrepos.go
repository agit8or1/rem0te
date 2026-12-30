package linuxpkg

import (
	"regexp"
	"sort"
	"strings"
)

// Repository refresh, repository by repository (0.259,
// linux.packages.refresh@1). A refresh that failed anywhere is never
// reported as clean: the whole refresh is ok only when the package manager
// said so with nothing on its error lines, and each repository is ok only
// when the refresh says it read it (APT's Hit/Get lines) or, for the other
// package managers, when the whole refresh was ok. A repository the error
// lines name is failed; an error line that names no repository is kept as
// "(unattributed)", so a failure is never lost because it could not be
// pinned on one source. Everything else is unknown (null).

// RepoRefresh is one repository's refresh.
type RepoRefresh struct {
	Repo  string  `json:"repo"`
	OK    *bool   `json:"ok"`
	Error *string `json:"error"`
}

// Unattributed names the failures no repository could be found for.
const Unattributed = "(unattributed)"

var (
	aptHitRE     = regexp.MustCompile(`^(?:Hit|Get|Ign):\d+ (\S+) (\S+)`)
	aptErrRepoRE = regexp.MustCompile(`^Err:\d+ (\S+) (\S+)`)
	aptFetchRE   = regexp.MustCompile(`(?:Failed to fetch |The repository ')(\S+?)/dists/([^/ ]+)/`)
	aptQuotedRE  = regexp.MustCompile(`The repository '(\S+) (\S+)(?: \S+)? Release'`)
	rpmRepoRE    = regexp.MustCompile(`(?i)repo(?:sitory)? ['"]([^'"]{1,200})['"]`)
	aptSummaryRE = regexp.MustCompile(`^[WE]: Some index files failed`)
	apkRepoRE    = regexp.MustCompile(`(?:fetching|opening|updating and opening) ([a-z]+://\S+?|/\S+?): `)
)

// RefreshByRepo attributes a refresh's result to its repositories. repos are
// the configured ones (Adapter.Repos), listed even when nothing was said
// about them.
func RefreshByRepo(pm PMKind, ri RefreshInfo, repos []TxnRepo) []RepoRefresh {
	state := map[string]*RepoRefresh{}
	order := []string{}
	get := func(name string) *RepoRefresh {
		if r, ok := state[name]; ok {
			return r
		}
		r := &RepoRefresh{Repo: name}
		state[name] = r
		order = append(order, name)
		return r
	}
	fail := func(name, line string) {
		r := get(name)
		r.OK = ptr(false)
		if r.Error == nil {
			l := line
			if len(l) > 300 {
				l = l[:300] + "…"
			}
			r.Error = &l
		}
	}
	whole := ri.OK != nil && *ri.OK
	if pm == PMApt {
		for _, l := range ri.Output {
			if m := aptHitRE.FindStringSubmatch(l); m != nil {
				r := get(m[1] + " " + m[2])
				if r.OK == nil {
					r.OK = ptr(true)
				}
			}
		}
	} else {
		for _, r := range repos {
			x := get(r.ID)
			if whole {
				x.OK = ptr(true)
			}
		}
	}
	var summary []string
	attributed := 0
	for _, e := range ri.Errors {
		name := ""
		switch pm {
		case PMApt:
			if m := aptErrRepoRE.FindStringSubmatch(e); m != nil {
				name = m[1] + " " + m[2]
			} else if m := aptQuotedRE.FindStringSubmatch(e); m != nil {
				name = m[1] + " " + m[2]
			} else if m := aptFetchRE.FindStringSubmatch(e); m != nil {
				name = m[1] + " " + m[2]
			}
		case PMDnf4, PMDnf5, PMYum, PMZypper:
			if m := rpmRepoRE.FindStringSubmatch(e); m != nil {
				name = m[1]
			}
		case PMApk:
			if m := apkRepoRE.FindStringSubmatch(e); m != nil {
				name = m[1]
			}
		}
		if name == "" {
			// APT's closing summary repeats failures already named above.
			if aptSummaryRE.MatchString(e) {
				summary = append(summary, e)
				continue
			}
			name = Unattributed
		}
		fail(name, e)
		attributed++
	}
	if attributed == 0 {
		for _, e := range summary {
			fail(Unattributed, e)
		}
	}
	if ri.OK != nil && !*ri.OK && len(ri.Errors) == 0 {
		fail(Unattributed, "the refresh failed and printed no error line")
	}
	out := make([]RepoRefresh, 0, len(order))
	for _, n := range order {
		if strings.TrimSpace(n) == "" {
			continue
		}
		out = append(out, *state[n])
	}
	// Failures first, then unknown, then read: a cap never hides a failure.
	rank := func(r RepoRefresh) int {
		switch {
		case r.OK != nil && !*r.OK:
			return 0
		case r.OK == nil:
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return out[i].Repo < out[j].Repo
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}
