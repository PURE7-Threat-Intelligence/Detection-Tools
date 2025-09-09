#!/bin/bash
# PURE7 Cyber Threat Intelligence & MDR - NPM Supply Chain Compromise Detection
# MITRE ATT&CK: T1195 (Supply Chain Compromise)
# Detection Rule: PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages

# ANSI Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
GRAY='\033[0;37m'
NC='\033[0m' # No Color

# Display PURE7 Banner
echo -e "${RED}================================================================================${NC}"
echo -e "${WHITE}PURE7 CYBER THREAT INTELLIGENCE & MANAGED DETECTION & RESPONSE (MDR)${NC}"
echo -e "${RED}================================================================================${NC}"
echo -e "${YELLOW}IOC Type: npm Package${NC}"
echo -e "${YELLOW}Associated Rule Name: PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages${NC}"
echo -e "${YELLOW}MITRE ATT&CK: T1195 (Supply Chain Compromise)${NC}"
echo -e "${YELLOW}Related Tags: malicious-package, npm, supply-chain, T1195${NC}"
echo ""
echo -e "${RED}THREAT DESCRIPTION:${NC}"
echo -e "${WHITE}Multiple highly popular npm packages (cumulative ~2B downloads) have been${NC}"
echo -e "${WHITE}compromised. Malicious modifications target cryptocurrency wallet hijacking.${NC}"
echo ""
echo -e "${RED}COMPROMISED PACKAGES:${NC}"
echo -e "${WHITE}ansi-styles, debug, chalk, supports-color, strip-ansi, ansi-regex,${NC}"
echo -e "${WHITE}wrap-ansi, color-convert, color-name, slice-ansi, error-ex, simple-swizzle,${NC}"
echo -e "${WHITE}supports-hyperlinks, has-ansi, chalk-template, backslash${NC}"
echo ""
echo -e "${GREEN}Detected & Reported By: PURE7 Cyber Threat Intelligence and MDR Team${NC}"
echo -e "${CYAN}For more insights, visit: https://www.pure7.com.tr/reports/${NC}"
echo -e "${RED}================================================================================${NC}"
echo ""

# Compromised package versions
declare -A compromised_packages=(
    ["ansi-regex"]="6.2.1"
    ["ansi-styles"]="6.2.2"
    ["backslash"]="0.2.1"
    ["chalk"]="5.6.1"
    ["chalk-template"]="1.1.1"
    ["color-convert"]="3.1.1"
    ["color-name"]="2.0.1"
    ["color-string"]="2.1.1"
    ["debug"]="4.4.2"
    ["error-ex"]="1.3.3"
    ["has-ansi"]="6.0.1"
    ["is-arrayish"]="0.3.3"
    ["simple-swizzle"]="0.2.3"
    ["slice-ansi"]="7.1.1"
    ["strip-ansi"]="7.1.1"
    ["supports-color"]="10.2.1"
    ["supports-hyperlinks"]="4.1.1"
    ["wrap-ansi"]="9.0.1"
)

found_compromised=false
detection_count=0
detection_results=()
timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo -e "${CYAN}[PURE7 MDR] Initiating comprehensive npm package vulnerability scan...${NC}"
echo -e "${YELLOW}[PURE7 MDR] Target packages: ${#compromised_packages[@]} known malicious versions${NC}"
echo -e "${YELLOW}[PURE7 MDR] Scan timestamp: $timestamp${NC}"
echo ""

# Function to log detections
log_detection() {
    local package_name="$1"
    local version="$2"
    local file_path="$3"
    local detection_type="$4"
    
    detection_results+=("PACKAGE:$package_name|VERSION:$version|FILE:$file_path|TYPE:$detection_type|RISK:CRITICAL")
    detection_count=$((detection_count + 1))
    found_compromised=true
    
    echo -e "${RED}[PURE7 THREAT DETECTED] $package_name@$version in $file_path${NC}"
}

# Check if jq is available for JSON parsing
if command -v jq &> /dev/null; then
    use_jq=true
    echo -e "${GREEN}[PURE7 MDR] Using jq for enhanced JSON parsing${NC}"
else
    use_jq=false
    echo -e "${YELLOW}[PURE7 MDR] jq not found, using fallback parsing method${NC}"
    echo -e "${YELLOW}[PURE7 MDR] Install jq for improved accuracy: apt-get install jq / brew install jq${NC}"
fi

echo ""
echo -e "${CYAN}[PURE7 MDR] Phase 1: Scanning package.json files...${NC}"

# Scan package.json files
package_json_count=0
while IFS= read -r -d '' file; do
    if [[ -f "$file" ]] && [[ "$file" != *"node_modules"* ]]; then
        package_json_count=$((package_json_count + 1))
        
        if [[ "$use_jq" == true ]]; then
            # Enhanced scanning with jq
            for dep_type in "dependencies" "devDependencies" "peerDependencies" "optionalDependencies"; do
                for package in "${!compromised_packages[@]}"; do
                    version=${compromised_packages[$package]}
                    
                    # Check if package exists in dependencies
                    installed_version=$(jq -r ".$dep_type[\"$package\"] // empty" "$file" 2>/dev/null)
                    
                    if [[ -n "$installed_version" && "$installed_version" != "null" ]]; then
                        # Clean version string (remove ^, ~, etc.)
                        clean_version=$(echo "$installed_version" | sed 's/^[\^~]//')
                        
                        if [[ "$clean_version" == "$version" ]] || [[ "$clean_version" == *"$version"* ]]; then
                            log_detection "$package" "$clean_version" "$file" "Direct Dependency ($dep_type)"
                        fi
                    fi
                done
            done
        else
            # Fallback grep-based scanning
            for package in "${!compromised_packages[@]}"; do
                version=${compromised_packages[$package]}
                
                if grep -q "\"$package\".*\"[~^]*$version\"" "$file" 2>/dev/null; then
                    log_detection "$package" "$version" "$file" "Direct Dependency"
                fi
            done
        fi
    fi
done < <(find . -name "package.json" -type f -print0 2>/dev/null)

echo -e "${GREEN}[PURE7 MDR] Scanned $package_json_count package.json files${NC}"

echo -e "${CYAN}[PURE7 MDR] Phase 2: Scanning package-lock.json files...${NC}"

# Scan package-lock.json files
lock_json_count=0
while IFS= read -r -d '' file; do
    if [[ -f "$file" ]]; then
        lock_json_count=$((lock_json_count + 1))
        
        if [[ "$use_jq" == true ]]; then
            for package in "${!compromised_packages[@]}"; do
                version=${compromised_packages[$package]}
                
                # Search in packages object for matching versions
                installed_version=$(jq -r ".packages | to_entries[] | select(.key | endswith(\"$package\")) | .value.version // empty" "$file" 2>/dev/null)
                
                if [[ "$installed_version" == "$version" ]]; then
                    log_detection "$package" "$installed_version" "$file" "Lock File Entry"
                fi
            done
        else
            # Fallback grep-based scanning for lock files
            for package in "${!compromised_packages[@]}"; do
                version=${compromised_packages[$package]}
                
                if grep -q "\"$package\"" "$file" 2>/dev/null && grep -A 5 "\"$package\"" "$file" | grep -q "\"version\": \"$version\""; then
                    log_detection "$package" "$version" "$file" "Lock File Entry"
                fi
            done
        fi
    fi
done < <(find . -name "package-lock.json" -type f -print0 2>/dev/null)

echo -e "${GREEN}[PURE7 MDR] Scanned $lock_json_count package-lock.json files${NC}"

echo -e "${CYAN}[PURE7 MDR] Phase 3: Scanning yarn.lock files...${NC}"

# Scan yarn.lock files
yarn_lock_count=0
while IFS= read -r -d '' file; do
    if [[ -f "$file" ]]; then
        yarn_lock_count=$((yarn_lock_count + 1))
        
        for package in "${!compromised_packages[@]}"; do
            version=${compromised_packages[$package]}
            
            # Look for package@version pattern and check the following lines for version
            if grep -q "^$package@" "$file" 2>/dev/null; then
                if grep -A 3 "^$package@" "$file" | grep -q "version \"$version\""; then
                    log_detection "$package" "$version" "$file" "Yarn Lock Entry"
                fi
            fi
        done
    fi
done < <(find . -name "yarn.lock" -type f -print0 2>/dev/null)

echo -e "${GREEN}[PURE7 MDR] Scanned $yarn_lock_count yarn.lock files${NC}"

echo ""
echo -e "${RED}================================================================================${NC}"
echo -e "${WHITE}PURE7 MDR THREAT ANALYSIS COMPLETE${NC}"
echo -e "${RED}================================================================================${NC}"

if [ "$found_compromised" = true ]; then
    echo -e "${RED}THREAT DETECTED: MALICIOUS NPM PACKAGES IDENTIFIED${NC}"
    echo -e "${RED}Total Compromised Packages Found: $detection_count${NC}"
    echo ""
    
    echo -e "${YELLOW}DETAILED DETECTION RESULTS:${NC}"
    echo -e "${YELLOW}=$(printf '=%.0s' {1..80})${NC}"
    
    for detection in "${detection_results[@]}"; do
        IFS='|' read -r -a parts <<< "$detection"
        package_info="${parts[0]#PACKAGE:}"
        version_info="${parts[1]#VERSION:}"
        file_info="${parts[2]#FILE:}"
        type_info="${parts[3]#TYPE:}"
        risk_info="${parts[4]#RISK:}"
        
        echo -e "${RED}Package: $package_info@$version_info${NC}"
        echo -e "${RED}Risk Level: $risk_info${NC}"
        echo -e "${WHITE}Detection Type: $type_info${NC}"
        echo -e "${WHITE}File Location: $file_info${NC}"
        echo -e "${YELLOW}MITRE ATT&CK: T1195 (Supply Chain Compromise)${NC}"
        echo -e "${GRAY}$(printf -- '-%.0s' {1..80})${NC}"
    done
    
    echo ""
    echo -e "${RED}PURE7 MDR IMMEDIATE RESPONSE ACTIONS:${NC}"
    echo -e "${WHITE}1. ISOLATE: Disconnect affected systems from network${NC}"
    echo -e "${WHITE}2. PURGE: Delete node_modules directory: rm -rf node_modules${NC}"
    echo -e "${WHITE}3. CLEAN: Update package.json with safe versions${NC}"
    echo -e "${WHITE}4. REINSTALL: Run: npm ci --package-lock-only${NC}"
    echo -e "${RED}5. CRYPTO SECURITY: If cryptocurrency wallets accessed, ROTATE ALL KEYS${NC}"
    echo -e "${WHITE}6. AUDIT: Review all recent cryptocurrency transactions${NC}"
    echo -e "${WHITE}7. MONITOR: Implement continuous monitoring for wallet activities${NC}"
    
    echo ""
    echo -e "${GREEN}SAFE VERSION OVERRIDES (package.json):${NC}"
    cat << 'EOF'
{
  "overrides": {
    "chalk": "5.6.0",
    "debug": "4.4.1",
    "ansi-styles": "6.2.1",
    "supports-color": "10.2.0",
    "strip-ansi": "7.1.0"
  }
}
EOF
    
else
    echo -e "${GREEN}SCAN RESULT: No compromised packages detected in current scan${NC}"
    echo -e "${YELLOW}RECOMMENDATION: Continue monitoring and run periodic scans${NC}"
    echo -e "${WHITE}BEST PRACTICE: Execute 'npm audit' for additional security checks${NC}"
fi

echo ""
echo -e "${RED}================================================================================${NC}"
echo -e "${WHITE}PURE7 CYBER THREAT INTELLIGENCE & MDR SERVICES${NC}"
echo -e "${GREEN}Advanced Threat Detection | Incident Response | Continuous Monitoring${NC}"
echo -e "${CYAN}Contact: https://www.pure7.com.tr | Enterprise Cybersecurity Solutions${NC}"
echo -e "${CYAN}Threat Intelligence Reports: https://www.pure7.com.tr/reports/${NC}"
echo -e "${RED}================================================================================${NC}"

# Generate JSON report for integration
report_file="PURE7_NPM_Threat_Report_$(date +%Y%m%d_%H%M%S).json"

cat > "$report_file" << EOF
{
  "timestamp": "$timestamp",
  "rule": "PURE7 - Supply Chain Compromise - T1195 - Malicious npm Packages",
  "mitre_attack": "T1195",
  "threat_actor": "Unknown",
  "total_detections": $detection_count,
  "scan_summary": {
    "package_json_files": $package_json_count,
    "lock_files": $lock_json_count,
    "yarn_files": $yarn_lock_count
  },
  "detections": [
EOF

# Add detection results to JSON
first=true
for detection in "${detection_results[@]}"; do
    IFS='|' read -r -a parts <<< "$detection"
    package_info="${parts[0]#PACKAGE:}"
    version_info="${parts[1]#VERSION:}"
    file_info="${parts[2]#FILE:}"
    type_info="${parts[3]#TYPE:}"
    risk_info="${parts[4]#RISK:}"
    
    if [[ "$first" == false ]]; then
        echo "," >> "$report_file"
    fi
    first=false
    
    cat >> "$report_file" << EOF
    {
      "package": "$package_info",
      "version": "$version_info",
      "file": "$file_info",
      "detection_type": "$type_info",
      "risk_level": "$risk_info",
      "mitre_technique": "T1195"
    }
EOF
done

cat >> "$report_file" << EOF
  ],
  "pure7_intelligence_url": "https://www.pure7.com.tr/reports/"
}
EOF

echo ""
echo -e "${CYAN}[PURE7 MDR] Threat intelligence report generated: $report_file${NC}"
echo -e "${CYAN}[PURE7 MDR] Report contains detailed IOCs and forensic data for incident response${NC}"

# Optional: Display ripgrep command for power users
if command -v rg &> /dev/null; then
    echo ""
    echo -e "${CYAN}ADVANCED DETECTION (ripgrep available):${NC}"
    echo -e "${WHITE}rg '(ansi-regex|ansi-styles|backslash|chalk|chalk-template|color-convert|color-name|color-string|debug|error-ex|has-ansi|is-arrayish|simple-swizzle|slice-ansi|strip-ansi|supports-color|supports-hyperlinks|wrap-ansi)\".*\"(6\\.2\\.1|6\\.2\\.2|0\\.2\\.1|5\\.6\\.1|1\\.1\\.1|3\\.1\\.1|2\\.0\\.1|2\\.1\\.1|4\\.4\\.2|1\\.3\\.3|6\\.0\\.1|0\\.3\\.3|0\\.2\\.3|7\\.1\\.1|10\\.2\\.1|4\\.1\\.1|9\\.0\\.1)' --type json${NC}"
fi

exit $([[ "$found_compromised" == true ]] && echo 1 || echo 0)