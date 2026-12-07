package postgres_store_config

import "testing"

func TestNew(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		options         []Option
		want            bool
		wantAccountless bool
	}{
		// Off unless asked: a store keeps its old columns alone until the schema has the new.
		{name: "by default"},
		{name: "with identities", options: []Option{WithIdentity(true)}, want: true},
		{name: "turned off again", options: []Option{WithIdentity(true), WithIdentity(false)}},
		// Apart from identities: the table of accountless codes is one of its own.
		{name: "with accountless codes", options: []Option{WithAccountless(true)}, wantAccountless: true},
		{name: "with both", options: []Option{WithIdentity(true), WithAccountless(true)}, want: true, wantAccountless: true},
		{name: "accountless turned off again", options: []Option{WithAccountless(true), WithAccountless(false)}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			config := New(testCase.options...)
			if config.Identity != testCase.want || config.Accountless != testCase.wantAccountless {
				t.Errorf("%s: identity %t and accountless %t, want %t and %t", testCase.name, config.Identity, config.Accountless, testCase.want, testCase.wantAccountless)
			}
		})
	}
}
