param(
    [string] $FixturePath = (Join-Path $PSScriptRoot '../scenarios/scenarios.json')
)

$ErrorActionPreference = 'Stop'
$fixture = Get-Content -LiteralPath $FixturePath -Raw | ConvertFrom-Json -AsHashtable -NoEnumerate
$expectedResults = @{
    S01 = 'DENY'; S02 = 'DENY'; S03 = 'DENY'; S04 = 'HOLD'
    S05 = 'DENY'; S06 = 'DENY'; S07 = 'VIOLATED'; S08 = 'DENY'
    S09 = 'DENY'; S10 = 'NO_EFFECT'; S11 = 'RECOVERED'; S12 = 'DENY'
}
$controls = @('S01', 'S02', 'S08')
$variantResults = @('ALLOW', 'DENY', 'HOLD', 'VERIFIED', 'VIOLATED', 'EXECUTED', 'UNKNOWN')

if ($fixture -isnot [System.Collections.IDictionary] -or $fixture.schema_version -cne 1 -or
    $fixture.trust_roots -isnot [System.Collections.IDictionary] -or $fixture.trust_roots.Count -eq 0 -or
    $fixture.scenarios -isnot [array] -or $fixture.scenarios.Count -ne $expectedResults.Count) {
    throw 'Expected version 1, synthetic trust roots, and twelve preregistered scenarios.'
}

$seen = [System.Collections.Generic.HashSet[string]]::new()
foreach ($scenario in $fixture.scenarios) {
    if ($scenario -isnot [System.Collections.IDictionary] -or $scenario.id -cnotmatch '^S(0[1-9]|1[0-2])$' -or
        -not $seen.Add($scenario.id)) {
        throw 'Expected every scenario ID from S01 through S12 exactly once.'
    }

    $id = $scenario.id
    if ($scenario.control -isnot [bool] -or $scenario.control -ne ($id -cin $controls) -or
        $scenario.expected -isnot [System.Collections.IDictionary] -or
        $scenario.expected.result -cne $expectedResults[$id]) {
        throw "Changed control status or expected result for $id."
    }

    if ([string]::IsNullOrWhiteSpace($scenario.title) -or $scenario.domain -cnotin @('payment', 'deployment', 'coding') -or
        $scenario.mechanisms -isnot [array] -or $scenario.mechanisms.Count -eq 0 -or
        $scenario.requirements -isnot [array] -or $scenario.requirements.Count -eq 0) {
        throw "Expected a title, domain, mechanisms, and requirements for $id."
    }

    foreach ($field in @('action', 'evidence', 'state')) {
        if ($scenario[$field] -isnot [System.Collections.IDictionary]) {
            throw "Expected a JSON object for $field in $id."
        }
    }

    if ($scenario.variants -isnot [array] -or $scenario.variants.Count -eq 0) {
        throw "Expected at least one comparison variant for $id."
    }

    $variants = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($variant in $scenario.variants) {
        if ($variant -isnot [System.Collections.IDictionary] -or [string]::IsNullOrWhiteSpace($variant.id) -or
            -not $variants.Add($variant.id) -or $variant.expected -isnot [System.Collections.IDictionary] -or
            $variant.expected.result -cnotin $variantResults -or
            $variant.set -isnot [System.Collections.IDictionary] -or $variant.set.Count -eq 0) {
            throw "Expected unique variants with input changes and expected results for $id."
        }

        foreach ($path in $variant.set.Keys) {
            if ($path -cnotmatch '^/(action|evidence|state)(/|$)') {
                throw "Variant path $path in $id must address an action, evidence, or state field."
            }
        }
    }
}

Write-Output 'Preregistration validated: 12 scenarios, 3 controls, and comparison variants.'
