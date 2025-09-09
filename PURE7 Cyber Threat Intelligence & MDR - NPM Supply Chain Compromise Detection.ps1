# PURE7 Cyber Threat Intelligence & MDR - NPM Supply Chain Compromise Detection
# MITRE ATT&CK: T1195 (Supply Chain Compromise)
# Detection Rule: PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages

Write-Host "================================================================================" -ForegroundColor Red
Write-Host "PURE7 CYBER THREAT INTELLIGENCE & MANAGED DETECTION & RESPONSE (MDR)" -ForegroundColor White
Write-Host "================================================================================" -ForegroundColor Red
Write-Host "IOC Type: npm Package" -ForegroundColor Yellow
Write-Host "Associated Rule Name: PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages" -ForegroundColor Yellow
Write-Host "MITRE ATT&CK: T1195 (Supply Chain Compromise)" -ForegroundColor Yellow
Write-Host "Related Tags: malicious-package, npm, supply-chain, T1195" -ForegroundColor Yellow
Write-Host ""
Write-Host "THREAT DESCRIPTION:" -ForegroundColor Red
Write-Host "Multiple highly popular npm packages (cumulative ~2B downloads) have been" -ForegroundColor White
Write-Host "compromised. Malicious modifications target cryptocurrency wallet hijacking." -ForegroundColor White
Write-Host ""
Write-Host "COMPROMISED PACKAGES:" -ForegroundColor Red
Write-Host "ansi-styles, debug, chalk, supports-color, strip-ansi, ansi-regex," -ForegroundColor White
Write-Host "wrap-ansi, color-convert, color-name, slice-ansi, error-ex, simple-swizzle," -ForegroundColor White
Write-Host "supports-hyperlinks, has-ansi, chalk-template, backslash" -ForegroundColor White
Write-Host ""
Write-Host "Detected & Reported By: PURE7 Cyber Threat Intelligence and MDR Team" -ForegroundColor Green
Write-Host "For more insights, visit: https://www.pure7.com.tr/reports/" -ForegroundColor Cyan
Write-Host "================================================================================" -ForegroundColor Red
Write-Host ""

# Compromised package versions with exact version mapping
$compromisedPackages = @{
    "ansi-regex" = "6.2.1"
    "ansi-styles" = "6.2.2" 
    "backslash" = "0.2.1"
    "chalk" = "5.6.1"
    "chalk-template" = "1.1.1"
    "color-convert" = "3.1.1"
    "color-name" = "2.0.1"
    "color-string" = "2.1.1"
    "debug" = "4.4.2"
    "error-ex" = "1.3.3"
    "has-ansi" = "6.0.1"
    "is-arrayish" = "0.3.3"
    "simple-swizzle" = "0.2.3"
    "slice-ansi" = "7.1.1"
    "strip-ansi" = "7.1.1"
    "supports-color" = "10.2.1"
    "supports-hyperlinks" = "4.1.1"
    "wrap-ansi" = "9.0.1"
}

$foundCompromised = $false
$detectionResults = @()
$searchDepth = 3

Write-Host "[PURE7 MDR] Initiating comprehensive npm package vulnerability scan..." -ForegroundColor Cyan
Write-Host "[PURE7 MDR] Scanning depth: $searchDepth levels" -ForegroundColor Yellow
Write-Host "[PURE7 MDR] Target packages: $($compromisedPackages.Count) known malicious versions" -ForegroundColor Yellow
Write-Host ""

function Scan-PackageJson {
    param([string]$FilePath)
    
    try {
        $content = Get-Content $FilePath -Raw | ConvertFrom-Json
        $dependencies = @{}
        
        # Merge all dependency types
        if ($content.dependencies) { $dependencies += $content.dependencies }
        if ($content.devDependencies) { $dependencies += $content.devDependencies }
        if ($content.peerDependencies) { $dependencies += $content.peerDependencies }
        if ($content.optionalDependencies) { $dependencies += $content.optionalDependencies }
        
        foreach ($dep in $dependencies.GetEnumerator()) {
            $packageName = $dep.Key
            $version = $dep.Value -replace '^[\^~]', ''  # Remove version prefixes
            
            if ($compromisedPackages.ContainsKey($packageName)) {
                if ($version -eq $compromisedPackages[$packageName] -or $version.Contains($compromisedPackages[$packageName])) {
                    $detection = @{
                        Package = $packageName
                        Version = $version
                        ExpectedMalicious = $compromisedPackages[$packageName]
                        File = $FilePath
                        Type = "Direct Dependency"
                        RiskLevel = "CRITICAL"
                    }
                    return $detection
                }
            }
        }
    }
    catch {
        Write-Host "[PURE7 MDR] Warning: Could not parse $FilePath" -ForegroundColor Yellow
    }
    return $null
}

function Scan-PackageLockJson {
    param([string]$FilePath)
    
    try {
        $content = Get-Content $FilePath -Raw | ConvertFrom-Json
        $detections = @()
        
        if ($content.packages) {
            foreach ($pkg in $content.packages.PSObject.Properties) {
                $packagePath = $pkg.Name
                $packageData = $pkg.Value
                
                # Extract package name from node_modules path
                if ($packagePath -match "node_modules/([^/]+)$") {
                    $packageName = $Matches[1]
                    
                    if ($compromisedPackages.ContainsKey($packageName) -and $packageData.version) {
                        if ($packageData.version -eq $compromisedPackages[$packageName]) {
                            $detection = @{
                                Package = $packageName
                                Version = $packageData.version
                                ExpectedMalicious = $compromisedPackages[$packageName]
                                File = $FilePath
                                Type = "Lock File Entry"
                                RiskLevel = "CRITICAL"
                            }
                            $detections += $detection
                        }
                    }
                }
            }
        }
        return $detections
    }
    catch {
        Write-Host "[PURE7 MDR] Warning: Could not parse $FilePath" -ForegroundColor Yellow
    }
    return @()
}

function Scan-YarnLock {
    param([string]$FilePath)
    
    try {
        $content = Get-Content $FilePath
        $detections = @()
        
        for ($i = 0; $i -lt $content.Length; $i++) {
            $line = $content[$i]
            
            foreach ($packageName in $compromisedPackages.Keys) {
                if ($line -match "^$packageName@.*:$") {
                    # Look for version in the next few lines
                    for ($j = $i + 1; $j -lt [Math]::Min($i + 5, $content.Length); $j++) {
                        if ($content[$j] -match "^\s*version\s+`"([^`"]+)`"") {
                            $version = $Matches[1]
                            if ($version -eq $compromisedPackages[$packageName]) {
                                $detection = @{
                                    Package = $packageName
                                    Version = $version
                                    ExpectedMalicious = $compromisedPackages[$packageName]
                                    File = $FilePath
                                    Type = "Yarn Lock Entry"
                                    RiskLevel = "CRITICAL"
                                }
                                $detections += $detection
                            }
                            break
                        }
                    }
                }
            }
        }
        return $detections
    }
    catch {
        Write-Host "[PURE7 MDR] Warning: Could not parse $FilePath" -ForegroundColor Yellow
    }
    return @()
}

# Scan package.json files
Write-Host "[PURE7 MDR] Phase 1: Scanning package.json files..." -ForegroundColor Cyan
$packageJsonFiles = Get-ChildItem -Recurse -Name "package.json" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch "node_modules" }
foreach ($file in $packageJsonFiles) {
    $result = Scan-PackageJson $file
    if ($result) {
        $detectionResults += $result
        $foundCompromised = $true
    }
}
Write-Host "[PURE7 MDR] Scanned $($packageJsonFiles.Count) package.json files" -ForegroundColor Green

# Scan package-lock.json files
Write-Host "[PURE7 MDR] Phase 2: Scanning package-lock.json files..." -ForegroundColor Cyan
$lockFiles = Get-ChildItem -Recurse -Name "package-lock.json" -ErrorAction SilentlyContinue
foreach ($file in $lockFiles) {
    $results = Scan-PackageLockJson $file
    if ($results.Count -gt 0) {
        $detectionResults += $results
        $foundCompromised = $true
    }
}
Write-Host "[PURE7 MDR] Scanned $($lockFiles.Count) package-lock.json files" -ForegroundColor Green

# Scan yarn.lock files
Write-Host "[PURE7 MDR] Phase 3: Scanning yarn.lock files..." -ForegroundColor Cyan
$yarnFiles = Get-ChildItem -Recurse -Name "yarn.lock" -ErrorAction SilentlyContinue
foreach ($file in $yarnFiles) {
    $results = Scan-YarnLock $file
    if ($results.Count -gt 0) {
        $detectionResults += $results
        $foundCompromised = $true
    }
}
Write-Host "[PURE7 MDR] Scanned $($yarnFiles.Count) yarn.lock files" -ForegroundColor Green

Write-Host ""
Write-Host "================================================================================" -ForegroundColor Red
Write-Host "PURE7 MDR THREAT ANALYSIS COMPLETE" -ForegroundColor White
Write-Host "================================================================================" -ForegroundColor Red

if ($foundCompromised) {
    Write-Host "THREAT DETECTED: MALICIOUS NPM PACKAGES IDENTIFIED" -ForegroundColor Red
    Write-Host "Total Compromised Packages Found: $($detectionResults.Count)" -ForegroundColor Red
    Write-Host ""
    
    Write-Host "DETAILED DETECTION RESULTS:" -ForegroundColor Yellow
    Write-Host "=" * 80 -ForegroundColor Yellow
    
    foreach ($detection in $detectionResults) {
        Write-Host "Package: $($detection.Package)@$($detection.Version)" -ForegroundColor Red
        Write-Host "Risk Level: $($detection.RiskLevel)" -ForegroundColor Red
        Write-Host "Detection Type: $($detection.Type)" -ForegroundColor White
        Write-Host "File Location: $($detection.File)" -ForegroundColor White
        Write-Host "MITRE ATT&CK: T1195 (Supply Chain Compromise)" -ForegroundColor Yellow
        Write-Host "-" * 80 -ForegroundColor Gray
    }
    
    Write-Host ""
    Write-Host "PURE7 MDR IMMEDIATE RESPONSE ACTIONS:" -ForegroundColor Red
    Write-Host "1. ISOLATE: Disconnect affected systems from network" -ForegroundColor White
    Write-Host "2. PURGE: Delete node_modules directory: Remove-Item -Recurse -Force node_modules" -ForegroundColor White
    Write-Host "3. CLEAN: Update package.json with safe versions" -ForegroundColor White
    Write-Host "4. REINSTALL: Run: npm ci --package-lock-only" -ForegroundColor White
    Write-Host "5. CRYPTO SECURITY: If cryptocurrency wallets accessed, ROTATE ALL KEYS" -ForegroundColor Red
    Write-Host "6. AUDIT: Review all recent cryptocurrency transactions" -ForegroundColor White
    Write-Host "7. MONITOR: Implement continuous monitoring for wallet activities" -ForegroundColor White
    
    Write-Host ""
    Write-Host "SAFE VERSION OVERRIDES (package.json):" -ForegroundColor Green
    Write-Host '@"' -ForegroundColor White
    Write-Host '{' -ForegroundColor White
    Write-Host '  "overrides": {' -ForegroundColor White
    Write-Host '    "chalk": "5.6.0",' -ForegroundColor White
    Write-Host '    "debug": "4.4.1",' -ForegroundColor White
    Write-Host '    "ansi-styles": "6.2.1"' -ForegroundColor White
    Write-Host '  }' -ForegroundColor White
    Write-Host '}' -ForegroundColor White
    Write-Host '"@' -ForegroundColor White
    
} else {
    Write-Host "SCAN RESULT: No compromised packages detected in current scan" -ForegroundColor Green
    Write-Host "RECOMMENDATION: Continue monitoring and run periodic scans" -ForegroundColor Yellow
    Write-Host "BEST PRACTICE: Execute 'npm audit' for additional security checks" -ForegroundColor White
}

Write-Host ""
Write-Host "================================================================================" -ForegroundColor Red
Write-Host "PURE7 CYBER THREAT INTELLIGENCE & MDR SERVICES" -ForegroundColor White
Write-Host "Advanced Threat Detection | Incident Response | Continuous Monitoring" -ForegroundColor Green
Write-Host "Contact: https://www.pure7.com.tr | Enterprise Cybersecurity Solutions" -ForegroundColor Cyan
Write-Host "Threat Intelligence Reports: https://www.pure7.com.tr/reports/" -ForegroundColor Cyan
Write-Host "================================================================================" -ForegroundColor Red

# Generate JSON report for integration
$reportData = @{
    timestamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ")
    rule = "PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages"
    mitre_attack = "T1195"
    threat_actor = "Unknown"
    total_detections = $detectionResults.Count
    compromised_packages = $detectionResults
    scan_summary = @{
        package_json_files = $packageJsonFiles.Count
        lock_files = $lockFiles.Count
        yarn_files = $yarnFiles.Count
    }
    pure7_intelligence_url = "https://www.pure7.com.tr/reports/"
}

$jsonReport = $reportData | ConvertTo-Json -Depth 4
$reportFile = "PURE7_NPM_Threat_Report_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
$jsonReport | Out-File -FilePath $reportFile -Encoding UTF8

Write-Host ""
Write-Host "[PURE7 MDR] Threat intelligence report generated: $reportFile" -ForegroundColor Cyan
Write-Host "[PURE7 MDR] Report contains detailed IOCs and forensic data for incident response" -ForegroundColor Cyan