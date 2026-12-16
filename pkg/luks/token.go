// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

// TokenType is the type of the LUKS2 token that records the KMS-wrapped KEK
// of a volume. The token opens nothing by itself: it names no keyslot, and
// cryptsetup has no plugin for it. It lets the header alone say which key
// opens it and how to get that key back from the KMS.
const TokenType = "cozystack-kek"

// KEKToken is the content of the TokenType token.
type KEKToken struct {
	KEKID      string `json:"kek-id"`
	WrappedKEK string `json:"wrapped-kek"`
}

type luks2Token struct {
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
	KEKToken
}

// KEKToken returns the TokenType token in the header on dev and its ID, or
// nil and -1 when there is none.
func (c *Cryptsetup) KEKToken(ctx context.Context, dev string) (*KEKToken, int, error) {
	res, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"luksDump", "--dump-json-metadata", dev}})
	if err != nil {
		return nil, -1, err
	}

	var meta struct {
		Tokens map[string]luks2Token `json:"tokens"`
	}

	if err := json.Unmarshal(res.Stdout, &meta); err != nil {
		return nil, -1, fmt.Errorf("failed to parse the LUKS2 metadata of %s: %w", dev, err)
	}

	best := -1

	var tok *KEKToken

	for id, t := range meta.Tokens {
		if t.Type != TokenType {
			continue
		}

		n, err := strconv.Atoi(id)
		if err != nil {
			continue
		}

		// Of several, the lowest ID wins, so the choice is stable.
		if best == -1 || n < best {
			best = n
			tok = &KEKToken{KEKID: t.KEKID, WrappedKEK: t.WrappedKEK}
		}
	}

	return tok, best, nil
}

// SetKEKToken writes tok into the header on dev: as a new token for an id
// below zero, otherwise in place of token id. A token needs no key.
func (c *Cryptsetup) SetKEKToken(ctx context.Context, dev string, id int, tok KEKToken) error {
	body, err := json.Marshal(luks2Token{Type: TokenType, Keyslots: []string{}, KEKToken: tok})
	if err != nil {
		return err
	}

	args := []string{"token", "import", "--json-file", "-"}

	if id >= 0 {
		args = append(args, "--token-id", strconv.Itoa(id), "--token-replace")
	}

	args = append(args, dev)

	_, err = c.run(ctx, Command{Name: "cryptsetup", Args: args, Stdin: body})

	return err
}
