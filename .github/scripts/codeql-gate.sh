#!/usr/bin/env bash
# Passes only with one complete CodeQL report without findings.
#
#   codeql-gate.sh DIRECTORY
#
# A report that is missing, cut, empty or of another shape is a failure and not
# a clean result.
set -euo pipefail
shopt -s nullglob
reports=("${1:?usage: codeql-gate.sh DIRECTORY}"/*.sarif)
fail() {
	echo "codeql-gate: $*" >&2
	exit 1
}
[[ ${#reports[@]} == 1 ]] || fail "expected one report and found ${#reports[@]}"
report=${reports[0]}

# The rules are in the driver, or in its packs when they are grouped.
rules='[.runs[].tool | (.driver, .extensions[]?) | .rules[]?] | length'
list() { echo "(.$1 | type == \"array\" and length > 0)"; }
# Slurped, so an empty file or two documents in one are also refused.
wrong=$(jq --slurp --raw-output "
	def need(\$ok; \$what): if \$ok then empty else \$what end;
	if length != 1 then \"one JSON document\" else .[0] |
	if type != \"object\" then \"an object\"
	elif .version != \"2.1.0\" then \"version 2.1.0\"
	elif $(list runs) | not then \"runs\"
	else .runs[] |
		need(.tool.driver.name == \"CodeQL\"; \"CodeQL as the tool\"),
		need(([.tool | (.driver, .extensions[]?) | .rules[]?] | length) > 0; \"rules\"),
		need($(list artifacts); \"analysed files\"),
		need($(list invocations); \"invocations\"),
		need(all(.invocations[]?; .executionSuccessful == true); \"a finished analysis\"),
		need(.results | type == \"array\"; \"a list of results\")
	end end
" "$report") || fail "the report cannot be read"
[[ -z $wrong ]] || fail "the report needs $(paste -sd, <<<"$wrong")"

found=$(jq '[.runs[].results[]] | length' "$report")
[[ $found =~ ^[0-9]+$ ]] || fail "the findings cannot be counted"
if [[ $found != 0 ]]; then
	jq --raw-output '.runs[].results[] | "\(.ruleId) \(.locations[0].physicalLocation.artifactLocation.uri):\(.locations[0].physicalLocation.region.startLine) \(.message.text)"' "$report" >&2 || true
	fail "$found findings"
fi
echo "codeql-gate: complete report, 0 findings, $(jq "$rules" "$report") rules, $(jq '[.runs[].artifacts[]] | length' "$report") files"
