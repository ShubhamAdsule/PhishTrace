# Scores the synthetic corpus offline and compares it with the recorded baseline.
# Pass --save to record a new baseline and rewrite docs/DETECTION_BENCHMARK.md.
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Setup

Invoke-Native $BackendDir $VenvPython (@('-m', 'benchmark') + $args)
