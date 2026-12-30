package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestChannelIDNormalization(t *testing.T) {
	cases := []struct {
		in   int64
		want int64
	}{
		{3407006535, 3407006535},
		{-1003407006535, 3407006535},
		{-100123456, 123456},
		{-3407006535, 3407006535},
		{0, 0},
	}
	for _, tc := range cases {
		c := Config{ChatID: tc.in}
		if got := c.ChannelID(); got != tc.want {
			t.Errorf("ChannelID(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestAllBotTokensDeduplication(t *testing.T) {
	c := Config{
		BotToken:  "tok1",
		BotTokens: []string{"tok1", " tok2 ", "", "tok3", "tok2"},
	}
	got := c.AllBotTokens()
	if len(got) != 3 || got[0] != "tok1" || got[1] != "tok2" || got[2] != "tok3" {
		t.Fatalf("unexpected tokens: %v", got)
	}
}

func TestEffectiveEncryptionKeyFromFile(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(kf, []byte("  super-random-key-32bytes  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Config{EncryptionKeyFile: kf}
	key, err := c.EffectiveEncryptionKey()
	if err != nil {
		t.Fatalf("EffectiveEncryptionKey: %v", err)
	}
	if key != "super-random-key-32bytes" {
		t.Fatalf("got %q, want %q", key, "super-random-key-32bytes")
	}
}
