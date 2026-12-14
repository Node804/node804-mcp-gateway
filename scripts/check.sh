#!/bin/sh
set -eu
export GOTOOLCHAIN=go1.27.5
exec go run ./scripts/check
