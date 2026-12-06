// Package waf solves AWS WAF challenge pages without a browser.
//
// The package covers the full challenge flow: finding the token host from a
// protected page, reading the per-distribution gokuProps, building the browser
// telemetry blob, encrypting it, solving the proof of work, posting the answer
// and returning the aws-waf-token value.
//
// Everything here is pure Go. The only network legs are the ones the protected
// site itself expects: the page, the inputs endpoint and the verify endpoint.
package waf
