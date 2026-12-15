//go:build linux || darwin

package devices

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The bomb tests: a hostile device list or keys file must be REFUSED without
// being read whole or expanded. They run in a CHILD copy of the test binary
// under GOMEMLIMIT and RLIMIT_AS (the `ulimit -v` of a shell), never against
// the host's memory, and a limit set in the test process itself would bind
// every other test. Same shape as internal/config/bomb_test.go.
const (
	bombEnv     = "CLAIMWARD_DEVICES_BOMB_CHILD"
	bombGoMem   = "64MiB"
	bombAddrMiB = 2048           // RLIMIT_AS of the child, MiB
	bombSparse  = int64(4) << 30 // 4 GiB, a sparse file: no disk, no memory
	bombBudget  = 16 << 20       // bytes a refusal may allocate
)

// bombFiles writes the hostile inputs and returns name -> path.
func bombFiles(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	out := map[string]string{}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sparse := func(name string) string {
		p := filepath.Join(dir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(bombSparse); err != nil {
			t.Skipf("no sparse files here: %v", err)
		}
		return p
	}
	out["list-sparse"] = sparse("big.jws")
	out["keys-sparse"] = sparse("big.keys")
	// Within the 1 MiB bound, but 300000 empty devices: a count bomb.
	out["payload-count"] = write("count.json", []byte(`{"devices":[`+strings.Repeat("{},", 300000)+`{}],"revoked":[]}`))
	// A nesting bomb: refused by the depth bound before anything is built.
	out["payload-deep"] = write("deep.json", []byte(`{"devices":`+strings.Repeat("[", MaxFileSize/2-16)+strings.Repeat("]", MaxFileSize/2-16)+`}`))
	// A keys file of many keys (the count bound), under its size bound.
	// Distinct valid keys, so that the refusal is the count and not a duplicate.
	var many strings.Builder
	for i := 0; i <= MaxKeys; i++ {
		k, _ := admin(t)
		many.WriteString(FormatPublicKey(k) + "\n")
	}
	out["keys-count"] = write("count.keys", []byte(many.String()))
	return out
}

// bombReason is the refusal each bomb must get: a bomb refused for another
// reason proves nothing about its bound.
var bombReason = map[string]string{
	"list-sparse":   "larger than",
	"keys-sparse":   "larger than",
	"payload-count": "more than 10000 array elements",
	"payload-deep":  "nested too deeply",
	"keys-count":    "more than 64 keys",
}

func TestBombsAreRefusedUnderAMemoryLimit(t *testing.T) {
	files := bombFiles(t)
	for name, path := range files {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestBombChild$", "-test.v")
			cmd.Env = append(os.Environ(), bombEnv+"="+name+"="+path, "GOMEMLIMIT="+bombGoMem)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "BOMB-REFUSED "+name) {
				t.Fatalf("child did not refuse %s: %v\n%s", name, err, out)
			}
		})
	}
}

// TestBombChild runs only in the child: it is a no-op in a normal run.
func TestBombChild(t *testing.T) {
	spec := os.Getenv(bombEnv)
	if spec == "" {
		t.Skip("child only")
	}
	name, path, _ := strings.Cut(spec, "=")
	rootUID = uint32(os.Getuid()) // the files are ours: the count bound must be reached
	lim := &syscall.Rlimit{Cur: bombAddrMiB << 20, Max: bombAddrMiB << 20}
	// darwin does not enforce RLIMIT_AS (and may refuse to set it); there the
	// GOMEMLIMIT and the allocation budget are the bound, on linux all three.
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, lim); err != nil && runtime.GOOS != "darwin" {
		t.Fatalf("setrlimit AS: %v", err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var err error
	switch {
	case strings.HasPrefix(name, "list"):
		var data []byte
		if data, err = ReadList(path); err == nil {
			_, err = Verify(data, nil, Options{Audience: aud})
		}
	case strings.HasPrefix(name, "payload"):
		var data []byte
		if data, err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		runtime.ReadMemStats(&before) // the file itself is not the refusal's cost
		_, err = ParsePayload(data)
	default:
		_, err = LoadKeys(path)
	}
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatalf("%s was accepted", name)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > bombBudget {
		t.Fatalf("%s: the refusal allocated %d bytes, budget %d", name, grew, bombBudget)
	}
	if want := bombReason[name]; want == "" || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: refused for the wrong reason: %v, want %q", name, err, want)
	}
	t.Logf("BOMB-REFUSED %s: %v", name, err)
}
