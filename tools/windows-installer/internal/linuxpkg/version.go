package linuxpkg

import (
	"errors"
	"strconv"
	"strings"
)

// Native version comparison, written in Go from each project's documented
// rules and held to Rem0te's own vectors constructed from those rules
// (testdata/vectors, version_test.go). No project's code or test files are
// copied. Each returns -1, 0 or 1.
//
//   - CompareDpkg: Debian Policy §5.6.12 (epoch, upstream, revision; '~'
//     sorts before everything, even the end of the string).
//   - CompareRPM: rpmvercmp as rpm documents it (segments of digits or
//     letters, '~' before and '^' after the end) over epoch:version-release.
//   - CompareAPK: apk-tools 3's version grammar
//     (digit{.digit}...{letter}{_suffix{#}}...{~hash}{-r#}).

// ---- dpkg ----

// DpkgVersion is a parsed Debian version.
type DpkgVersion struct {
	Epoch    int
	Upstream string
	Revision string
}

// ParseDpkg parses a Debian version as dpkg's parseversion does: surrounding
// blanks ignored, the epoch before the first ':', the revision after the
// last '-'.
func ParseDpkg(s string) (DpkgVersion, error) {
	s = strings.Trim(s, " \t")
	if s == "" {
		return DpkgVersion{}, errors.New("version string is empty")
	}
	if strings.ContainsAny(s, " \t") {
		return DpkgVersion{}, errors.New("version string has embedded spaces")
	}
	v := DpkgVersion{}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		ep := s[:i]
		if ep == "" {
			return DpkgVersion{}, errors.New("epoch in version is empty")
		}
		for _, c := range ep {
			if c < '0' || c > '9' {
				return DpkgVersion{}, errors.New("epoch in version is not number")
			}
		}
		n, err := strconv.ParseInt(ep, 10, 32)
		if err != nil {
			return DpkgVersion{}, errors.New("epoch in version is too big")
		}
		v.Epoch = int(n)
		s = s[i+1:]
		if s == "" {
			return DpkgVersion{}, errors.New("nothing after colon in version number")
		}
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		v.Revision = s[i+1:]
		if v.Revision == "" {
			return DpkgVersion{}, errors.New("revision number is empty")
		}
		s = s[:i]
	}
	v.Upstream = s
	if v.Upstream == "" {
		return DpkgVersion{}, errors.New("version number is empty")
	}
	if c := v.Upstream[0]; c < '0' || c > '9' {
		return DpkgVersion{}, errors.New("version number does not start with digit")
	}
	for _, c := range v.Upstream {
		if !isAlnum(byte(c)) && !strings.ContainsRune(".-+~:", c) {
			return DpkgVersion{}, errors.New("invalid character in version number")
		}
	}
	for _, c := range v.Revision {
		if !isAlnum(byte(c)) && !strings.ContainsRune(".+~", c) {
			return DpkgVersion{}, errors.New("invalid character in revision number")
		}
	}
	return v, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// dpkgOrder is a non-digit character's weight: '~' below the end of the
// string, letters by value, every other character after all letters.
func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

func dpkgVerrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return sign(firstDiff)
		}
	}
	return 0
}

// CompareDpkgVersions compares two parsed Debian versions.
func CompareDpkgVersions(a, b DpkgVersion) int {
	if a.Epoch != b.Epoch {
		return sign(a.Epoch - b.Epoch)
	}
	if r := dpkgVerrevcmp(a.Upstream, b.Upstream); r != 0 {
		return r
	}
	return dpkgVerrevcmp(a.Revision, b.Revision)
}

// CompareDpkg compares two Debian version strings. A string that does not
// parse is compared as its split parts anyway, as dpkg --compare-versions
// does after warning.
func CompareDpkg(a, b string) int {
	return CompareDpkgVersions(lenientDpkg(a), lenientDpkg(b))
}

func lenientDpkg(s string) DpkgVersion {
	if v, err := ParseDpkg(s); err == nil {
		return v
	}
	s = strings.TrimSpace(s)
	v := DpkgVersion{}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		if n, err := strconv.Atoi(s[:i]); err == nil {
			v.Epoch = n
		}
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		v.Revision = s[i+1:]
		s = s[:i]
	}
	v.Upstream = s
	return v
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// ---- rpm ----

// RPMVerCmp compares two version (or release) strings by rpm's rules.
func RPMVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		// '~' sorts before everything, the end of the string included.
		if (i < len(a) && a[i] == '~') || (j < len(b) && b[j] == '~') {
			if i >= len(a) || a[i] != '~' {
				return 1
			}
			if j >= len(b) || b[j] != '~' {
				return -1
			}
			i++
			j++
			continue
		}
		// '^' sorts after the end of the string, before anything else.
		if (i < len(a) && a[i] == '^') || (j < len(b) && b[j] == '^') {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if a[i] != '^' {
				return 1
			}
			if b[j] != '^' {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		isNum := isDigit(a[i])
		if isNum {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		x, y := a[si:i], b[sj:j]
		if y == "" {
			// Segments of different kinds: a number is newer than letters.
			if isNum {
				return 1
			}
			return -1
		}
		if isNum {
			x = strings.TrimLeft(x, "0")
			y = strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	ai, bj := i < len(a), j < len(b)
	switch {
	case !ai && !bj:
		return 0
	case ai:
		return 1
	}
	return -1
}

// EVR is an rpm epoch:version-release.
type EVR struct {
	Epoch   string
	Version string
	Release string
}

// ParseEVR splits [epoch:]version[-release].
func ParseEVR(s string) EVR {
	e := EVR{}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		e.Epoch = s[:i]
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		e.Release = s[i+1:]
		s = s[:i]
	}
	e.Version = s
	return e
}

// String is the EVR as dnf names it: epoch only when it is not zero.
func (e EVR) String() string {
	s := e.Version
	if e.Release != "" {
		s += "-" + e.Release
	}
	if e.Epoch != "" && e.Epoch != "0" {
		s = e.Epoch + ":" + s
	}
	return s
}

// CompareRPM compares two [epoch:]version[-release] strings. A missing
// epoch is 0; a release is compared only when both have one, as rpm does
// for a dependency that names none.
func CompareRPM(a, b string) int {
	x, y := ParseEVR(a), ParseEVR(b)
	ex, ey := x.Epoch, y.Epoch
	if ex == "" {
		ex = "0"
	}
	if ey == "" {
		ey = "0"
	}
	if ex != ey {
		nx, errx := strconv.ParseInt(ex, 10, 64)
		ny, erry := strconv.ParseInt(ey, 10, 64)
		if errx == nil && erry == nil {
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		} else if r := RPMVerCmp(ex, ey); r != 0 {
			return r
		}
	}
	if r := RPMVerCmp(x.Version, y.Version); r != 0 {
		return r
	}
	if x.Release == "" || y.Release == "" {
		return 0
	}
	return RPMVerCmp(x.Release, y.Release)
}

// ---- apk ----

type apkTok int

const (
	apkInitialDigit apkTok = iota
	apkDigit
	apkLetter
	apkSuffix
	apkSuffixNo
	apkCommitHash
	apkRevisionNo
	apkEnd
	apkInvalid
)

// Suffix ranks: the pre-release ones below "no suffix", the others above.
const (
	sufInvalid = iota
	sufAlpha
	sufBeta
	sufPre
	sufRC
	sufNone
	sufCVS
	sufSVN
	sufGit
	sufHg
	sufP
)

var apkSuffixes = map[string]int{"alpha": sufAlpha, "beta": sufBeta, "pre": sufPre, "rc": sufRC, "cvs": sufCVS, "svn": sufSVN, "git": sufGit, "hg": sufHg, "p": sufP}

type apkState struct {
	tok    apkTok
	suffix int
	number uint64
	value  string
	rest   string
	numOK  bool
}

func (t *apkState) digits() {
	n := 0
	for n < len(t.rest) && isDigit(t.rest[n]) {
		n++
	}
	t.value = t.rest[:n]
	t.rest = t.rest[n:]
	if n == 0 {
		t.tok = apkInvalid
		return
	}
	v, err := strconv.ParseUint(t.value, 10, 64)
	t.number, t.numOK = v, err == nil
}

func (t *apkState) first(s string) {
	t.rest = s
	t.tok = apkInitialDigit
	t.digits()
}

func (t *apkState) next() {
	if t.rest == "" {
		t.tok = apkEnd
		return
	}
	c := t.rest[0]
	switch {
	case c >= 'a' && c <= 'z':
		if t.tok > apkDigit {
			t.tok = apkInvalid
			return
		}
		t.value = t.rest[:1]
		t.tok = apkLetter
		t.rest = t.rest[1:]
	case c == '.' || isDigit(c):
		if c == '.' {
			if t.tok > apkDigit {
				t.tok = apkInvalid
				return
			}
			t.rest = t.rest[1:]
		}
		switch t.tok {
		case apkInitialDigit, apkDigit:
			t.tok = apkDigit
		case apkSuffix:
			t.tok = apkSuffixNo
		default:
			t.tok = apkInvalid
			return
		}
		t.digits()
	case c == '_':
		if t.tok > apkSuffixNo {
			t.tok = apkInvalid
			return
		}
		t.rest = t.rest[1:]
		n := 0
		for n < len(t.rest) && t.rest[n] >= 'a' && t.rest[n] <= 'z' {
			n++
		}
		t.value = t.rest[:n]
		t.rest = t.rest[n:]
		t.suffix = apkSuffixes[t.value]
		if t.suffix == sufInvalid {
			t.tok = apkInvalid
			return
		}
		t.tok = apkSuffix
	case c == '~':
		if t.tok >= apkCommitHash {
			t.tok = apkInvalid
			return
		}
		t.rest = t.rest[1:]
		n := 0
		for n < len(t.rest) && (isDigit(t.rest[n]) || (t.rest[n] >= 'a' && t.rest[n] <= 'f')) {
			n++
		}
		t.value = t.rest[:n]
		t.rest = t.rest[n:]
		if n == 0 {
			t.tok = apkInvalid
			return
		}
		t.tok = apkCommitHash
	case c == '-':
		if t.tok >= apkRevisionNo || !strings.HasPrefix(t.rest, "-r") {
			t.tok = apkInvalid
			return
		}
		t.rest = t.rest[2:]
		t.tok = apkRevisionNo
		t.digits()
	default:
		t.tok = apkInvalid
	}
}

func apkTokenCmp(a, b *apkState) int {
	stringSort := func() int {
		n := len(a.value)
		if len(b.value) < n {
			n = len(b.value)
		}
		if c := strings.Compare(a.value[:n], b.value[:n]); c != 0 {
			return c
		}
		return sign(len(a.value) - len(b.value))
	}
	cmpU := func(x, y uint64) int {
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	}
	switch a.tok {
	case apkDigit:
		// A leading zero means a string comparison, as in Gentoo's rules.
		if a.value[0] == '0' || b.value[0] == '0' {
			return stringSort()
		}
		fallthrough
	case apkInitialDigit, apkSuffixNo, apkRevisionNo:
		if !a.numOK || !b.numOK {
			return stringSort()
		}
		return cmpU(a.number, b.number)
	case apkLetter:
		return cmpU(uint64(a.value[0]), uint64(b.value[0]))
	case apkSuffix:
		return sign(a.suffix - b.suffix)
	}
	return stringSort()
}

func apkCompare(a, b string, fuzzy bool) int {
	var ta, tb apkState
	ta.first(a)
	tb.first(b)
	for ta.tok == tb.tok && ta.tok < apkEnd {
		if r := apkTokenCmp(&ta, &tb); r != 0 {
			return r
		}
		ta.next()
		tb.next()
	}
	if ta.tok == tb.tok {
		return 0
	}
	if tb.tok == apkEnd && fuzzy {
		return 0
	}
	if ta.tok == apkSuffix && ta.suffix < sufNone {
		return -1
	}
	if tb.tok == apkSuffix && tb.suffix < sufNone {
		return 1
	}
	if ta.tok > tb.tok {
		return -1
	}
	if tb.tok > ta.tok {
		return 1
	}
	return 0
}

// CompareAPK compares two Alpine package versions.
func CompareAPK(a, b string) int { return apkCompare(a, b, false) }

// ValidAPKVersion reports whether s is a well-formed Alpine version.
func ValidAPKVersion(s string) bool {
	var t apkState
	for t.first(s); t.tok < apkEnd; t.next() {
	}
	return t.tok == apkEnd
}

// APKVersionMatch reports whether a <op> b holds, with apk's operators
// (<, <=, =, >=, >, ~, <~, >~). '~' is apk's fuzzy match: b is a prefix of a.
func APKVersionMatch(a, op, b string) bool {
	fuzzy := strings.Contains(op, "~")
	r := apkCompare(a, b, fuzzy)
	ok := false
	for _, c := range op {
		switch c {
		case '<':
			ok = ok || r < 0
		case '>':
			ok = ok || r > 0
		case '=', '~':
			ok = ok || r == 0
		}
	}
	return ok
}
