#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../lib/common.sh
source "$HERE/../../lib/common.sh"

SCENARIO=remediation-fallback

body() {
  echo "[$SCENARIO] adding decisions of the unknown type 'throttle' and one ban"
  lapi_add_decision 10.0.0.1 throttle 5m
  lapi_add_decision 10.0.0.2 throttle 5m
  lapi_add_decision 10.0.0.3 throttle 5m
  lapi_add_decision 10.0.0.4 ban 5m

  echo "[$SCENARIO] remediationFallback: ban -> an unknown type is banned (403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/ban" 403 -H "X-Forwarded-For: 10.0.0.1"

  echo "[$SCENARIO] remediationFallback: captcha -> an unknown type gets the captcha page"
  assert_body_contains "http://127.0.0.1:${WEB_PORT}/captcha" "E2E_CAPTCHA_PAGE_MARKER" -H "X-Forwarded-For: 10.0.0.2"

  echo "[$SCENARIO] remediationFallback: ignore -> an unknown type passes (200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/ignore" 200 -H "X-Forwarded-For: 10.0.0.3"

  echo "[$SCENARIO] remediationFallback: ignore -> a ban is still a ban (403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/ignore" 403 -H "X-Forwarded-For: 10.0.0.4"

  echo "[$SCENARIO] one IP on every router: the shared cache keeps the decision, each middleware applies its fallback"
  lapi_add_decision 10.0.0.5 throttle 5m
  assert_status "http://127.0.0.1:${WEB_PORT}/ignore" 200 -H "X-Forwarded-For: 10.0.0.5"
  assert_status "http://127.0.0.1:${WEB_PORT}/ban" 403 -H "X-Forwarded-For: 10.0.0.5"
  assert_body_contains "http://127.0.0.1:${WEB_PORT}/captcha" "E2E_CAPTCHA_PAGE_MARKER" -H "X-Forwarded-For: 10.0.0.5"
  assert_status "http://127.0.0.1:${WEB_PORT}/ignore" 200 -H "X-Forwarded-For: 10.0.0.5"
}

run_scenario "$SCENARIO" "$HERE" body
