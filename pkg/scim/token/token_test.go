package token

import (
	"bytes"
	"strings"
	"testing"
)

const testPrefix = "example_scim_"

func TestGenerate(t *testing.T) {
	t.Parallel()

	first, firstHash := Generate(testPrefix)
	second, _ := Generate(testPrefix)

	if !strings.HasPrefix(first, testPrefix) || len(first) != len(testPrefix)+encodedLength {
		t.Fatalf("got %q, want the prefix and %d characters", first, encodedLength)
	}
	if first == second {
		t.Fatal("two tokens are the same")
	}
	if !bytes.Equal(firstHash, Hash(first)) {
		t.Fatal("the hash returned is not the token's hash")
	}
	if !WellFormed(testPrefix, first) {
		t.Fatal("a generated token is not well formed")
	}
}

func TestWellFormed(t *testing.T) {
	t.Parallel()

	token, _ := Generate(testPrefix)
	random := strings.TrimPrefix(token, testPrefix)

	testCases := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "a generated token", token: token, want: true},
		{name: "another prefix", token: "other_" + random, want: false},
		{name: "no prefix", token: random, want: false},
		{name: "too short", token: token[:len(token)-1], want: false},
		{name: "too long", token: token + "A", want: false},
		{name: "not base64url", token: testPrefix + strings.Repeat("+", encodedLength), want: false},
		{name: "padded", token: testPrefix + random[:len(random)-1] + "=", want: false},
		{name: "empty", token: "", want: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := WellFormed(testPrefix, testCase.token); got != testCase.want {
				t.Fatalf("%s: got %v, want %v", testCase.name, got, testCase.want)
			}
		})
	}
}

func TestHash(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		a, b string
		same bool
	}{
		{name: "the same token", a: "x", b: "x", same: true},
		{name: "different tokens", a: "x", b: "y", same: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			hash := Hash(testCase.a)
			if len(hash) != 32 {
				t.Fatalf("%s: a hash of %d bytes", testCase.name, len(hash))
			}
			if bytes.Equal(hash, Hash(testCase.b)) != testCase.same {
				t.Fatalf("%s: equal is %v", testCase.name, !testCase.same)
			}
		})
	}
}
