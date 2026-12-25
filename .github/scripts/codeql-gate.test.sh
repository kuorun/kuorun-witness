#!/usr/bin/env bash
# Shows that the gate opens with a clean report and closes with anything else.
set -euo pipefail
gate=$(cd "$(dirname "$0")" && pwd)/codeql-gate.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
clean='{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"a"}]}},"artifacts":[{"location":{"uri":"a.js"}}],"invocations":[{"executionSuccessful":true}],"results":[]}]}'
failed=0
# expect pass|fail NAME CONTENT
expect() {
	rm -rf "$work/found" && mkdir "$work/found"
	printf '%s' "$3" >"$work/found/a.sarif"
	check "$1" "$2"
}
check() {
	local got=pass
	bash "$gate" "$work/found" >"$work/out" 2>&1 || got=fail
	if [[ $got == "$1" ]]; then echo "ok   $1  $2"; else
		echo "BAD  expected $1, got $got  $2"
		cat "$work/out"
		failed=1
	fi
}
change() { jq --compact-output "$1" <<<"$clean"; }

expect pass "a complete report without findings" "$clean"
expect pass "the rules grouped in packs" "$(change '.runs[0].tool |= (.driver.rules = [] | .extensions = [{"name":"p","rules":[{"id":"a"}]}])')"
expect fail "one finding" "$(change '.runs[0].results = [{"ruleId":"js/xss","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js"},"region":{"startLine":1}}}]}]')"
expect fail "a finding without a place" "$(change '.runs[0].results = [{}]')"
expect fail "a finding in the second run" "$(change '.runs += [.runs[0] | .results = [{"ruleId":"x"}]]')"
expect fail "malformed JSON" '{"version":"2.1.0","runs":['
expect fail "an empty file" ''
expect fail "two documents in one file" "$clean$clean"
expect fail "JSON that is not a report" '[]'
expect fail "no runs" "$(change 'del(.runs)')"
expect fail "an empty list of runs" "$(change '.runs = []')"
expect fail "runs that are not a list" "$(change '.runs = {}')"
expect fail "no results" "$(change 'del(.runs[0].results)')"
expect fail "results that are null" "$(change '.runs[0].results = null')"
expect fail "no results in the second run" "$(change '.runs += [.runs[0] | del(.results)]')"
expect fail "an analysis that did not finish" "$(change '.runs[0].invocations[0].executionSuccessful = false')"
expect fail "an analysis that does not say whether it finished" "$(change 'del(.runs[0].invocations)')"
expect fail "an analysis without rules" "$(change '.runs[0].tool.driver.rules = []')"
expect fail "packs without rules" "$(change '.runs[0].tool |= (.driver.rules = [] | .extensions = [{"name":"p","rules":[]}])')"
expect fail "an analysis without files" "$(change '.runs[0].artifacts = []')"
expect fail "another tool" "$(change '.runs[0].tool.driver.name = "Other"')"
expect fail "another version of the format" "$(change '.version = "2.0.0"')"
rm "$work/found/a.sarif" && check fail "no report"
rm -r "$work/found" && check fail "no directory"
mkdir "$work/found" && printf '%s' "$clean" | tee "$work/found/a.sarif" >"$work/found/b.sarif" && check fail "two reports"
exit "$failed"
