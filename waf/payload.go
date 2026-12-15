package waf

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/url"
	"strings"
)

type inputsResponse struct {
	Challenge     json.RawMessage `json:"challenge"`
	ChallengeType string          `json:"challenge_type"`
	Difficulty    int             `json:"difficulty"`
	Memory        int             `json:"memory"`
}

type challengeInput struct {
	Input string `json:"input"`
}

// parseInputs validates the shape and resolves the algorithm. An unknown
// challenge_type is reported, never guessed: a wrong answer burns a token slot.
func parseInputs(body []byte) (*inputsResponse, string, challengeSpec, error) {
	var in inputsResponse
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, "", challengeSpec{}, fmt.Errorf("waf: inputs json: %w", err)
	}
	if len(in.Challenge) == 0 || string(in.Challenge) == "null" {
		return nil, "", challengeSpec{}, fmt.Errorf("waf: inputs response has no challenge")
	}

	var ci challengeInput
	if err := json.Unmarshal(in.Challenge, &ci); err != nil || ci.Input == "" {
		// Very old distributions put the input token in a bare string.
		var s string
		if json.Unmarshal(in.Challenge, &s) != nil || s == "" {
			return nil, "", challengeSpec{}, fmt.Errorf("waf: challenge has no input token")
		}
		ci.Input = s
	}

	spec, err := lookupChallenge(in.ChallengeType)
	if err != nil {
		return nil, "", challengeSpec{}, err
	}
	return &in, ci.Input, spec, nil
}

type signalValue struct {
	// Present is capitalised on the wire. It is not a typo.
	Present string `json:"Present"`
}

type signalEntry struct {
	Name  string      `json:"name"`
	Value signalValue `json:"value"`
}

type verifyPayload struct {
	Challenge     json.RawMessage `json:"challenge"`
	Solution      string          `json:"solution"`
	Signals       []signalEntry   `json:"signals"`
	Checksum      string          `json:"checksum"`
	ExistingToken *string         `json:"existing_token"`
	Client        string          `json:"client"`
	Domain        string          `json:"domain"`
	Metrics       []metric        `json:"metrics"`
	GokuProps     json.RawMessage `json:"goku_props,omitempty"`
}

type metadataPayload struct {
	Challenge     json.RawMessage `json:"challenge"`
	Solution      any             `json:"solution"`
	Signals       []signalEntry   `json:"signals"`
	Checksum      string          `json:"checksum"`
	ExistingToken any             `json:"existing_token"`
	Client        string          `json:"client"`
	Domain        string          `json:"domain"`
	Metrics       []metric        `json:"metrics"`
	GokuProps     json.RawMessage `json:"goku_props,omitempty"`
}

// buildVerifyBody renders either the plain JSON verify body or the multipart
// body the bandwidth endpoint expects.
func buildVerifyBody(spec challengeSpec, challenge json.RawMessage, solution, sum, sealed, domain string, existing *string, ms []metric, goku *GokuProps) ([]byte, string, error) {
	signals := []signalEntry{{Name: "Zoey", Value: signalValue{Present: sealed}}}

	var rawGoku json.RawMessage
	if goku != nil {
		rawGoku = goku.Raw
	}

	if spec.kind == powBandwidth {
		meta := metadataPayload{
			Challenge:     challenge,
			Solution:      nil,
			Signals:       signals,
			Checksum:      sum,
			ExistingToken: nil,
			Client:        "Browser",
			Domain:        domain,
			Metrics:       ms,
			GokuProps:     rawGoku,
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return nil, "", fmt.Errorf("waf: marshal metadata: %w", err)
		}
		body, ctype, err := buildMultipart(solution, string(metaJSON))
		if err != nil {
			return nil, "", err
		}
		return body, ctype, nil
	}

	payload := verifyPayload{
		Challenge:     challenge,
		Solution:      solution,
		Signals:       signals,
		Checksum:      sum,
		ExistingToken: existing,
		Client:        "Browser",
		Domain:        domain,
		Metrics:       ms,
		GokuProps:     rawGoku,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", fmt.Errorf("waf: marshal verify body: %w", err)
	}
	return body, "text/plain;charset=UTF-8", nil
}

// buildMultipart builds the mp_verify body. mime/multipart is used rather than
// string concatenation so the CRLF and quoting rules are the standard ones.
func buildMultipart(solution, metadata string) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.SetBoundary(randomBoundary()); err != nil {
		return nil, "", fmt.Errorf("waf: multipart boundary: %w", err)
	}
	if err := w.WriteField("solution_data", solution); err != nil {
		return nil, "", fmt.Errorf("waf: multipart solution: %w", err)
	}
	if err := w.WriteField("solution_metadata", metadata); err != nil {
		return nil, "", fmt.Errorf("waf: multipart metadata: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, "", fmt.Errorf("waf: multipart close: %w", err)
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

const boundaryAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomBoundary() string {
	const prefix = "----WebKitFormBoundary"
	const n = 16
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		for i := range buf {
			buf[i] = boundaryAlphabet[i%len(boundaryAlphabet)]
		}
		return prefix + string(buf)
	}
	for i := range buf {
		buf[i] = boundaryAlphabet[int(buf[i])%len(boundaryAlphabet)]
	}
	return prefix + string(buf)
}

// inputsEndpoint appends /inputs?client=browser unless the base already points
// at an inputs mount.
func inputsEndpoint(chal string) (string, error) {
	u, err := url.Parse(chal)
	if err != nil {
		return "", fmt.Errorf("waf: challenge url: %w", err)
	}
	path := strings.TrimSuffix(u.Path, "/")
	if strings.HasSuffix(path, "/inputs") {
		u.Path = path
	} else {
		u.Path = path + "/inputs"
	}
	q := u.Query()
	q.Set("client", "browser")
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String(), nil
}

// verifyEndpoint swaps the inputs mount for the verify/mp_verify endpoint.
func verifyEndpoint(chal, endpoint string) (string, error) {
	u, err := url.Parse(chal)
	if err != nil {
		return "", fmt.Errorf("waf: challenge url: %w", err)
	}
	path := strings.TrimSuffix(u.Path, "/")
	path = strings.TrimSuffix(path, "/inputs")
	u.Path = path + "/" + endpoint
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}
