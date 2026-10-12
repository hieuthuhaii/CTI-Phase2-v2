$ErrorActionPreference = "Stop"

$Root       = Split-Path -Parent $PSScriptRoot
$Baseline   = Join-Path $Root "output\haha1_normalized.json"
$FixtureDir = Join-Path $Root "tests\fixtures"

New-Item -ItemType Directory -Force $FixtureDir | Out-Null

# UTF-8 WITHOUT BOM
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Load-Json {
    param(
        [string]$Path
    )

    return (
        Get-Content $Path -Raw |
        ConvertFrom-Json
    )
}

function Save-JsonNoBom {
    param(
        [object]$Object,
        [string]$Path
    )

    $Json = $Object |
        ConvertTo-Json -Depth 100

    $FullPath = [System.IO.Path]::GetFullPath($Path)

    [System.IO.File]::WriteAllText(
        $FullPath,
        $Json,
        $Utf8NoBom
    )
}

if (-not (Test-Path $Baseline)) {
    throw "Baseline not found: $Baseline"
}

Write-Host ""
Write-Host "============================================"
Write-Host "GENERATING STIX TEST CASES"
Write-Host "============================================"

# CASE 00 - VALID BASELINE
$j = Load-Json $Baseline
Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "00_valid_baseline.json")
Write-Host "[OK] 00_valid_baseline.json"

# CASE 01 - INVALID INDICATOR PATTERN
$j = Load-Json $Baseline
$IpIndicator = $j.objects |
    Where-Object {
        $_.type -eq "indicator" -and
        $_.pattern -like "*ipv4-addr*"
    } |
    Select-Object -First 1

if (-not $IpIndicator) {
    throw "IPv4 indicator not found"
}

$IpIndicator.pattern = "[ipv4-addr:value = 185.10.20.30]"

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "01_invalid_pattern.json")
Write-Host "[OK] 01_invalid_pattern.json"

# CASE 02 - MALFORMED UUID
$j = Load-Json $Baseline

$Indicator = $j.objects |
    Where-Object {
        $_.type -eq "indicator"
    } |
    Select-Object -First 1

if (-not $Indicator) {
    throw "Indicator not found"
}

$OldId = $Indicator.id
$BadId = "indicator--NOT-A-VALID-UUID"
$Indicator.id = $BadId

$Report = $j.objects |
    Where-Object {
        $_.type -eq "report"
    } |
    Select-Object -First 1

$Report.object_refs = @(
    $Report.object_refs |
    ForEach-Object {
        if ($_ -eq $OldId) {
            $BadId
        }
        else {
            $_
        }
    }
)

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "02_invalid_uuid.json")
Write-Host "[OK] 02_invalid_uuid.json"

# CASE 03 - DANGLING RELATIONSHIP REFERENCE
$j = Load-Json $Baseline

$Relationship = $j.objects |
    Where-Object {
        $_.type -eq "relationship"
    } |
    Select-Object -First 1

if (-not $Relationship) {
    throw "Relationship not found"
}

$Relationship.target_ref =
    "attack-pattern--11111111-1111-4111-8111-111111111111"

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "03_dangling_relationship.json")
Write-Host "[OK] 03_dangling_relationship.json"

# CASE 04 - REPORT OBJECT_REFS MISSING ONE OBJECT
$j = Load-Json $Baseline

$Report = $j.objects |
    Where-Object {
        $_.type -eq "report"
    } |
    Select-Object -First 1

$Victim = $j.objects |
    Where-Object {
        $_.type -eq "indicator"
    } |
    Select-Object -First 1

if (-not $Report -or -not $Victim) {
    throw "Report or indicator not found"
}

$Report.object_refs = @(
    $Report.object_refs |
    Where-Object {
        $_ -ne $Victim.id
    }
)

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "04_missing_report_ref.json")
Write-Host "[OK] 04_missing_report_ref.json"

# CASE 05 - ATTACK PATTERN NAME MISSING
$j = Load-Json $Baseline

$Attack = $j.objects |
    Where-Object {
        $_.type -eq "attack-pattern"
    } |
    Select-Object -First 1

if (-not $Attack) {
    throw "Attack-pattern not found"
}

$Attack.PSObject.Properties.Remove("name")

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "05_missing_attack_name.json")
Write-Host "[OK] 05_missing_attack_name.json"

# CASE 06 - INDICATOR PATTERN_TYPE MISSING
$j = Load-Json $Baseline

$Indicator = $j.objects |
    Where-Object {
        $_.type -eq "indicator"
    } |
    Select-Object -First 1

if (-not $Indicator) {
    throw "Indicator not found"
}

$Indicator.PSObject.Properties.Remove("pattern_type")

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "06_missing_pattern_type.json")
Write-Host "[OK] 06_missing_pattern_type.json"

# CASE 07 - INDICATOR PATTERN ITSELF MISSING
$j = Load-Json $Baseline

$Indicator = $j.objects |
    Where-Object {
        $_.type -eq "indicator"
    } |
    Select-Object -First 1

if (-not $Indicator) {
    throw "Indicator not found"
}

$Indicator.PSObject.Properties.Remove("pattern")

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "07_missing_indicator_pattern.json")
Write-Host "[OK] 07_missing_indicator_pattern.json"

# CASE 08 - DUPLICATE OBJECT ID
$j = Load-Json $Baseline

$Indicators = @(
    $j.objects |
    Where-Object {
        $_.type -eq "indicator"
    }
)

if ($Indicators.Count -lt 2) {
    throw "Need at least two indicators"
}

$Indicators[1].id = $Indicators[0].id

Save-JsonNoBom `
    -Object $j `
    -Path (Join-Path $FixtureDir "08_duplicate_object_id.json")
Write-Host "[OK] 08_duplicate_object_id.json"

Write-Host ""
Write-Host "============================================"
Write-Host "DONE"
Write-Host "============================================"
Write-Host "Fixtures: $FixtureDir"
