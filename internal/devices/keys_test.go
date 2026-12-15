package devices

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKeys(t *testing.T) {
	a, _ := admin(t)
	b, _ := admin(t)
	la, lb := FormatPublicKey(a), FormatPublicKey(b)
	got, err := ParseKeys([]byte("# the admin\n\n" + la + "\n# next\n" + lb + "\r\n"))
	if err != nil || len(got) != 2 || !got[0].Equal(a) {
		t.Fatalf("good file: %v", err)
	}
	bad := map[string]string{
		"empty":         "",
		"comments only": "# nothing\n",
		"trailing sp":   la + " \n",
		"leading sp":    " " + la + "\n",
		"inline #":      la + " # c\n",
		"duplicate":     la + "\n" + la + "\n",
		"prefix":        strings.Replace(la, "ed25519:", "ed448:", 1) + "\n",
		"short":         la[:20] + "\n",
		"padded":        la + "=\n",
		"two per line":  la + " " + lb + "\n",
	}
	for name, s := range bad {
		if _, err := ParseKeys([]byte(s)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var many strings.Builder
	for i := 0; i <= MaxKeys; i++ {
		k, _ := admin(t)
		many.WriteString(FormatPublicKey(k) + "\n")
	}
	if _, err := ParseKeys([]byte(many.String())); err == nil {
		t.Error("more than MaxKeys accepted")
	}
	if _, err := ParseKeys(make([]byte, MaxKeysFile+1)); err == nil {
		t.Error("oversized keys file accepted")
	}
}

func TestPrivateKeyFile(t *testing.T) {
	dir := t.TempDir()
	_, priv := admin(t)
	p := filepath.Join(dir, "k")
	if err := WritePrivateKey(p, priv); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if err := WritePrivateKey(p, priv); err == nil {
		t.Fatal("overwrote an existing key")
	}
	got, err := LoadPrivateKey(p)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("load: %v", err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(p); err == nil {
		t.Fatal("group-readable signing key accepted")
	}
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("ed25519-seed:AAAA\n"), 0o600)
	if _, err := LoadPrivateKey(p); err == nil {
		t.Fatal("short seed accepted")
	}
}
