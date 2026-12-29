package linuxpkg

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// The version-ordering vectors are Rem0te's own (testdata/vectors/*.txt):
// cases constructed from each package manager's documented rules, cited in
// each file's header. Format: "A OP B  # rule", or "valid X" / "invalid X".

type vector struct {
	line    int
	a, op   string
	b       string
	isValid string // "valid" or "invalid" for a grammar line
}

func readVectors(t *testing.T, name string) []vector {
	t.Helper()
	f, err := os.Open("testdata/vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []vector
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		l := sc.Text()
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case len(f) == 2 && (f[0] == "valid" || f[0] == "invalid"):
			v := f[1]
			if v == "<empty>" {
				v = ""
			}
			v = strings.ReplaceAll(v, "<sp>", " ")
			out = append(out, vector{line: n, a: v, isValid: f[0]})
		case len(f) == 3:
			out = append(out, vector{line: n, a: f[0], op: f[1], b: f[2]})
		default:
			t.Fatalf("%s:%d: unreadable vector %q", name, n, sc.Text())
		}
	}
	return out
}

// checkOrder asserts a OP b and its mirror b OP' a.
func checkOrder(t *testing.T, name string, v vector, cmp func(a, b string) int) {
	t.Helper()
	want := map[string]int{"<": -1, "=": 0, ">": 1}[v.op]
	if _, ok := map[string]bool{"<": true, "=": true, ">": true}[v.op]; !ok {
		t.Fatalf("%s:%d: operator %q", name, v.line, v.op)
	}
	if got := cmp(v.a, v.b); got != want {
		t.Errorf("%s:%d: compare(%q, %q) = %d, want %d", name, v.line, v.a, v.b, got, want)
	}
	if got := cmp(v.b, v.a); got != -want {
		t.Errorf("%s:%d: compare(%q, %q) = %d, want %d", name, v.line, v.b, v.a, got, -want)
	}
}

func TestCompareDpkgVectors(t *testing.T) {
	order, grammar := 0, 0
	for _, v := range readVectors(t, "dpkg-version.txt") {
		if v.isValid != "" {
			_, err := ParseDpkg(v.a)
			if (err == nil) != (v.isValid == "valid") {
				t.Errorf("dpkg-version.txt:%d: ParseDpkg(%q) error = %v, want %s", v.line, v.a, err, v.isValid)
			}
			grammar++
			continue
		}
		checkOrder(t, "dpkg-version.txt", v, CompareDpkg)
		order++
	}
	if order+grammar < 100 {
		t.Fatalf("only %d dpkg vectors", order+grammar)
	}
	t.Logf("%d dpkg ordering and %d grammar vectors", order, grammar)
}

func TestRPMVerCmpVectors(t *testing.T) {
	n := 0
	for _, v := range readVectors(t, "rpm-vercmp.txt") {
		checkOrder(t, "rpm-vercmp.txt", v, RPMVerCmp)
		n++
	}
	m := 0
	for _, v := range readVectors(t, "rpm-evr.txt") {
		checkOrder(t, "rpm-evr.txt", v, CompareRPM)
		m++
	}
	if n < 150 {
		t.Fatalf("only %d rpmvercmp vectors", n)
	}
	t.Logf("%d rpmvercmp and %d epoch:version-release vectors", n, m)
}

func TestCompareAPKVectors(t *testing.T) {
	n := 0
	for _, v := range readVectors(t, "apk-version.txt") {
		n++
		switch {
		case v.isValid != "":
			if ValidAPKVersion(v.a) != (v.isValid == "valid") {
				t.Errorf("apk-version.txt:%d: ValidAPKVersion(%q), want %s", v.line, v.a, v.isValid)
			}
		case v.op == "~" || v.op == "!~":
			if APKVersionMatch(v.a, "~", v.b) != (v.op == "~") {
				t.Errorf("apk-version.txt:%d: %s %s %s does not hold", v.line, v.a, v.op, v.b)
			}
		default:
			checkOrder(t, "apk-version.txt", v, CompareAPK)
			for _, op := range []string{"<", "=", ">"} {
				if APKVersionMatch(v.a, op, v.b) != (op == v.op) {
					t.Errorf("apk-version.txt:%d: APKVersionMatch(%q, %q, %q)", v.line, v.a, op, v.b)
				}
			}
		}
	}
	if n < 150 {
		t.Fatalf("only %d apk vectors", n)
	}
	t.Logf("%d apk vectors", n)
}
