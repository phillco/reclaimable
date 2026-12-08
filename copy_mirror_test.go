package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mirrorEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.Cfg.CopyMirrors = &CopyMirrors{"producer", filepath.Join(e.Root, "data/mirrors"), []string{"models"}}
	e.Cfg.DenyNames = append(e.Cfg.DenyNames, "models", "receipts")
	e.Cfg.DenySequences = [][]string{{"experiments", "results"}}
	return e
}

func TestCopyMirrorScopeAndDenies(t *testing.T) {
	for _, tc := range []struct {
		name, dir, owner, file, want string
		legacy, exact                bool
	}{
		{"copy", "mirrors/copy", "producer", "project/Models/model.swift", "", false, false},
		{"legacy", "mirrors/copy", "producer", "project/Models/model.swift", "deny-listed", true, false},
		{"wrong owner", "mirrors/copy", "other", "project/Models/model.swift", "deny-listed", false, false},
		{"other root", "copies/copy", "producer", "project/Models/model.swift", "deny-listed", false, false},
		{"too deep", "mirrors/other/copy", "producer", "project/Models/model.swift", "deny-listed", false, false},
		{"dot directory", "mirrors/.JJ-Repos", "producer", "project/Models/model.swift", "deny-listed", false, false},
		{"models file", "mirrors/copy", "producer", "project/Models", "deny-listed", false, false},
		{"other name", "mirrors/copy", "producer", "project/receipts/data", "deny-listed", false, false},
		{"sequence", "mirrors/copy", "producer", "project/experiments/results/file", "deny-listed", false, false},
		{"builtin", "mirrors/copy", "producer", "project/pictures.photoslibrary/photo", "deny-listed", false, false},
		{"exact", "mirrors/copy", "producer", "project/Models/model.swift", "deny-listed", false, true},
		{"legacy exact", "mirrors/copy", "producer", "project/file", "nested repo", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := mirrorEnv(t)
			fields := map[string]any{"owner": tc.owner, "kind": "mirror", "ttl": "1h"}
			if !tc.legacy {
				fields["copy_of"] = "client:/work"
			}
			folder := e.make(t, tc.dir, 4*day, map[string][]byte{tc.file: {}, "project/.jj/repo": {}}, fields)
			if tc.exact {
				e.Cfg.DenyExact = append(e.Cfg.DenyExact, filepath.Join(folder, tc.file))
			}
			e.A.RepoState = func(path string) (string, string) {
				if path == filepath.Join(folder, "project") {
					return "jj-secondary", "dirty"
				}
				return "", ""
			}
			v := safetyEval(e, folder)
			if tc.want != "" {
				check(t, !v.Safe && strings.Contains(v.Reason, tc.want), "%+v", v)
			} else {
				check(t, v.Safe && v.Expired, "%+v", v)
				ok, detail := e.A.removeFolder(v, true, e.Cfg, e.Reg)
				check(t, ok, "copy was not removed: %s", detail)
			}
		})
	}
}

func TestCopyMirrorHonorsExpiredNestedMarker(t *testing.T) {
	e := mirrorEnv(t)
	folder := e.make(t, "mirrors/copy", 4*day, nil, map[string]any{
		"owner": "producer", "kind": "mirror", "copy_of": "client:/work",
	})
	e.make(t, "mirrors/copy/independent", 4*day, map[string][]byte{"checkout/.git/config": {}}, nil)
	e.A.RepoState = func(path string) (string, string) {
		if filepath.Base(path) == "checkout" {
			return "git-primary", ""
		}
		return "", ""
	}
	v := safetyEval(e, folder)
	check(t, !v.Safe && strings.Contains(v.Reason, "nested git-primary repository"), "%+v", v)
}

func TestCopyOfValidation(t *testing.T) {
	e := mirrorEnv(t)
	for _, value := range []any{" ", nil, 12} {
		folder := e.make(t, "mirrors/copy", 4*day, nil, map[string]any{"kind": "mirror", "copy_of": value})
		v := safetyEval(e, folder)
		check(t, !v.Safe && strings.Contains(v.Reason, "copy_of"), "%+v", v)
	}
	folder := filepath.Join(e.Root, "data/mirrors/cli")
	mark := []string{"mark", folder, "-o", "producer", "-r", "rerun"}
	check(t, e.A.main(append(mark, "--copy-of", "client:/work")) == 2, "non-mirror accepted copy_of")
	check(t, e.A.main(append(mark, "-k", "mirror", "--copy-of", "")) == 2, "blank copy_of accepted")
	check(t, e.A.main(append(mark, "-k", "mirror", "--copy-of", "client:/work")) == 0, "mirror mark failed")
	check(t, e.A.main(append(mark, "-k", "scratch")) == 2, "changed kind of attested mirror")
	m, err := e.A.readMarker(folder)
	must(t, err)
	check(t, m.CopyOf == "client:/work", "wrong provenance: %+v", m)
	folder = e.make(t, "other-kind", 4*day, nil, map[string]any{"kind": "scratch", "copy_of": "client:/work"})
	check(t, !safetyEval(e, folder).Safe, "non-mirror marker accepted copy_of")
}

func TestCopyMirrorPressureAndFinalUseCheck(t *testing.T) {
	e := mirrorEnv(t)
	e.Cfg.Floor, e.Cfg.Target = 1<<30, 1<<30
	e.A.FreeBytes = func(string) (int64, error) { return 0, nil }
	fields := map[string]any{"owner": "producer", "kind": "mirror", "copy_of": "client:/work"}
	old := e.make(t, "mirrors/old", 25*3600, nil, fields)
	fresh := e.make(t, "mirrors/fresh", 23*3600, nil, fields)
	recent := safetyEval(e, fresh)
	available := safetyEval(e, old)
	planned, err := e.A.planChecked([]*Verdict{recent, available}, e.Cfg)
	must(t, err)
	check(t, len(planned) == 1 && planned[0].V.Folder == old, "pressure plan: %+v", planned)
	ok, detail := e.A.removeFolder(recent, true, e.Cfg, e.Reg, true)
	check(t, !ok && strings.Contains(detail, "last 24h"), "recent mirror: %v %s", ok, detail)

	e.A.OpenFiles = func(string) string { return "open files: test" }
	check(t, !safetyEval(e, old).Safe, "copy mirror bypassed open-files check")
	e.A.OpenFiles = func(string) string { return "" }
	unlock, err := lockFile(filepath.Join(old, ".reclaimable-use"))
	must(t, err)
	ok, detail = e.A.removeFolder(available, true, e.Cfg, e.Reg, true)
	unlock()
	check(t, !ok && strings.Contains(detail, "mirror in use"), "in-flight mirror: %v %s", ok, detail)
	_, err = os.Stat(old)
	must(t, err)
	check(t, safetyEval(e, old).Safe, "released kernel lock still protects the mirror")
}

func TestNestedCopyMirrorKeepsAncestor(t *testing.T) {
	e := mirrorEnv(t)
	wrapper := e.make(t, "mirrors", 4*day, nil, nil)
	copy := e.make(t, "mirrors/copy", 4*day, nil, map[string]any{
		"owner": "producer", "kind": "mirror", "copy_of": "client:/work",
	})
	e.Cfg.DenyExact = append(e.Cfg.DenyExact, filepath.Join(copy, "blob.bin"))
	v := safetyEval(e, wrapper)
	check(t, !v.Safe && strings.Contains(v.Reason, "nested marker") && strings.Contains(v.Reason, "deny-listed"), "%+v", v)
}

func TestCopyMirrorUseChecksSurviveAliasAndMove(t *testing.T) {
	e := mirrorEnv(t)
	folder := e.make(t, "mirrors/copy", 12*3600, nil, map[string]any{
		"owner": "producer", "kind": "mirror", "copy_of": "client:/work", "move_to": "/parked",
	})
	// Model a case-insensitive root without making this test depend on the host filesystem.
	canonical := e.Cfg.CopyMirrors.Root
	alias := filepath.Join(filepath.Dir(canonical), "MiRrOrS")
	e.Cfg.CopyMirrors.Root = alias
	e.A.Identity = func(path string) (FileIdentity, bool) {
		if path == alias {
			path = canonical
		}
		return identity(path)
	}
	v := safetyEval(e, folder)
	check(t, v.Safe && v.Action == "move" && e.A.pressureWait(v.Marker, e.Cfg) > 0, "%+v", v)
	e.Cfg.DenyExact = append(e.Cfg.DenyExact, filepath.Join(folder, "blob.bin"))
	v = safetyEval(e, folder)
	check(t, !v.Safe && strings.Contains(v.Reason, "deny-listed"), "%+v", v)
	unlock, err := lockFile(filepath.Join(folder, ".reclaimable-use"))
	must(t, err)
	defer unlock()
	v = safetyEval(e, folder)
	check(t, !v.Safe && strings.Contains(v.Reason, "mirror in use"), "%+v", v)
}

func TestUnregisteredCopyMirrorIsDiscoveredEveryRun(t *testing.T) {
	e := mirrorEnv(t)
	mirror := e.make(t, "mirrors/copy", 7*3600, nil, map[string]any{
		"owner": "producer", "kind": "mirror", "copy_of": "client:/work", "ttl": "6h",
	})
	// A recent full scan: only the copy-mirror rescan can find this marker.
	reg := map[string]any{"markers": map[string]any{}, "last_scan": e.A.Now()}
	folders, err := e.A.discover(e.Cfg, reg, false, nil)
	must(t, err)
	check(t, len(folders) == 1 && folders[0] == mirror, "copy mirror not discovered: %v", folders)
	check(t, dict(mapEntry(reg, "markers")[mirror]) != nil, "copy mirror not registered")

	e.Cfg.CopyMirrors = nil
	reg = map[string]any{"markers": map[string]any{}, "last_scan": e.A.Now()}
	folders, err = e.A.discover(e.Cfg, reg, false, nil)
	must(t, err)
	check(t, len(folders) == 0, "discovered without a copy-mirror policy: %v", folders)
}

func TestEveryRunMirrorDiscoveryStaysWithinPolicy(t *testing.T) {
	e := mirrorEnv(t)
	fields := map[string]any{"owner": "producer", "kind": "mirror", "copy_of": "client:/work"}
	other := e.make(t, "mirrors/other-owner", 7*3600, nil, map[string]any{"owner": "someone", "kind": "mirror", "copy_of": "client:/x"})
	nested := e.make(t, "mirrors/plain/scratch", 7*3600, nil, nil)
	hidden := e.make(t, "mirrors/.hidden", 7*3600, nil, fields)
	mirror := e.make(t, "mirrors/copy", 7*3600, nil, fields)
	reg := map[string]any{"markers": map[string]any{}, "last_scan": e.A.Now()}
	folders, err := e.A.discover(e.Cfg, reg, false, nil)
	must(t, err)
	check(t, len(folders) == 1 && folders[0] == mirror, "want only the policy mirror, got %v (not %s %s %s)", folders, other, nested, hidden)

	// A mirror root outside the configured roots is left to explicit scans.
	e.Cfg.Roots = []string{filepath.Join(e.Root, "elsewhere")}
	reg = map[string]any{"markers": map[string]any{}, "last_scan": e.A.Now()}
	folders, err = e.A.discover(e.Cfg, reg, false, nil)
	must(t, err)
	check(t, len(folders) == 0, "discovered outside roots: %v", folders)
}
