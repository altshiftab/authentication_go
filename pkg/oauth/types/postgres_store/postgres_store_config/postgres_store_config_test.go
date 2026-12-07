package postgres_store_config

import "testing"

func TestNew(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		options []Option
		want    bool
	}{
		// Off unless asked: a store keeps its old columns alone until the schema has the new.
		{name: "by default"},
		{name: "with identities", options: []Option{WithIdentity(true)}, want: true},
		{name: "turned off again", options: []Option{WithIdentity(true), WithIdentity(false)}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := New(testCase.options...).Identity; got != testCase.want {
				t.Errorf("%s: identity %t, want %t", testCase.name, got, testCase.want)
			}
		})
	}
}
