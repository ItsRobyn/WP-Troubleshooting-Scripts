#!/usr/bin/env bash
# =============================================================
# ssl-dns-check.sh — DNS Checker
# =============================================================
# Usage: ./ssl-dns-check.sh example.com
#        ./ssl-dns-check.sh www.example.com  (www is stripped/swapped)
#
# Checks:
#   • WHOIS domain registration info (registrar, dates, expiry, lock)
#   • SSL certificate validity on both bare and www domains
#   • A records point to the expected IP range (199.16.172.x / 199.16.173.x)
#   • No AAAA records present
#   • CAA records (if any) allow both letsencrypt.org and pki.goog
#   • DNSSEC is either off, or signed and validating correctly (broken = issue)
#
# Requirements: curl, dig, openssl, python3, whois (optional)
# All reads. Zero writes. Safe for production.
# =============================================================

set -euo pipefail

# ── Colours ──────────────────────────────────────────────────
RED='\033[0;31m'; YLW='\033[0;33m'; GRN='\033[0;32m'
PRI='\033[1;38;2;182;29;111m'   # #b61d6f — primary (bars/headings)
SEC='\033[1;38;2;255;255;255m'  # #ffffff — secondary (titles)
GRY='\033[3;38;2;136;146;160m'  # grey italic — notes/info
BLD='\033[1m'; RST='\033[0m'
BAR="$(printf '─%.0s' {1..64})"

# ── Args ──────────────────────────────────────────────────────
INPUT="${1:-}"
if [[ -z "$INPUT" ]]; then
    echo "Usage: $0 <domain>"
    echo "  Example: $0 example.com"
    exit 1
fi

# Strip protocol/path, lowercase
DOMAIN=$(echo "$INPUT" | sed -E 's|https?://||' | cut -d/ -f1 | tr '[:upper:]' '[:lower:]')

# Normalise to bare + www pair
if [[ "$DOMAIN" == www.* ]]; then
    BARE_DOMAIN="${DOMAIN#www.}"
    WWW_DOMAIN="$DOMAIN"
else
    BARE_DOMAIN="$DOMAIN"
    WWW_DOMAIN="www.$DOMAIN"
fi

# ── Helpers ───────────────────────────────────────────────────
section() { echo -e "\n${PRI}${BAR}${RST}\n${SEC}  $1${RST}\n${PRI}${BAR}${RST}\n"; }
row()     { printf "  ${BLD}%-38s${RST} %s\n" "$1" "$2"; }
good()    { echo -e "  ${GRN}✓ $1${RST}"; }
warn()    { echo -e "  ${YLW}⚠ $1${RST}"; }
bad()     { echo -e "  ${RED}✗ $1${RST}"; }
note()    { echo -e "  ${GRY}↳ $1${RST}"; }

# Returns 0 if IP is in the expected range (199.16.172.1-254 or 199.16.173.1-254)
is_pressable_ip() {
    local ip="$1"
    if [[ "$ip" =~ ^199\.16\.17[23]\.([0-9]{1,3})$ ]]; then
        local oct="${BASH_REMATCH[1]}"
        (( oct >= 1 && oct <= 254 )) && return 0
    fi
    return 1
}

# Returns 0 if IP falls within a known Cloudflare range
is_cloudflare_ip() {
    local ip="$1"
    python3 - "$ip" <<'PYEOF' 2>/dev/null
import ipaddress, sys
try:
    addr = ipaddress.ip_address(sys.argv[1])
    cf_ranges = [
        '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '104.16.0.0/13',   '104.24.0.0/14',   '108.162.192.0/18',
        '131.0.72.0/22',   '141.101.64.0/18',  '162.158.0.0/15',
        '172.64.0.0/13',   '173.245.48.0/20',  '188.114.96.0/20',
        '190.93.240.0/20', '197.234.240.0/22', '198.41.128.0/17',
    ]
    sys.exit(0 if any(addr in ipaddress.ip_network(r) for r in cf_ranges) else 1)
except Exception:
    sys.exit(1)
PYEOF
}

# ── Global tracking ───────────────────────────────────────────
declare -a POSITIVES=()
declare -a ISSUES=()
declare -a NOTICES=()   # worth knowing, but not a problem
SSL_BARE_OK=false
SSL_WWW_OK=false

# ── File output setup ─────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_BASENAME="dns-check-$(date -u '+%Y-%m-%d-%H%M%S')-${BARE_DOMAIN}.txt"
REPORT_FILENAME="${SCRIPT_DIR}/${REPORT_BASENAME}"
REPORT_TMPFILE="$(mktemp)"
exec 3>&1 1>"$REPORT_TMPFILE" 2>&1
tail -f "$REPORT_TMPFILE" >&3 &
TAIL_PID=$!
sleep 0.1

# ── Header ────────────────────────────────────────────────────
echo -e "\n${PRI}"
echo -e "  ┌──────────────────────────────────────────────────────────┐"
echo -e "  │${SEC}                      DNS Checker                         ${PRI}│"
echo -e "  │${SEC}                    ssl-dns-check.sh                      ${PRI}│"
echo -e "  │${SEC}                       By Robyn                           ${PRI}│"
echo -e "  └──────────────────────────────────────────────────────────┘${RST}"
echo ""
printf "  ${BLD}%-20s${RST} %s\n" "Version"     "2.1.1"
printf "  ${BLD}%-20s${RST} %s\n" "Generated"   "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
printf "  ${BLD}%-20s${RST} %s\n" "Bare domain" "$BARE_DOMAIN"
printf "  ${BLD}%-20s${RST} %s\n" "WWW domain"  "$WWW_DOMAIN"

# ─────────────────────────────────────────────────────────────
# 1. WHOIS / DOMAIN REGISTRATION
# ─────────────────────────────────────────────────────────────
section "1. WHOIS / DOMAIN REGISTRATION"

if ! command -v whois &>/dev/null; then
    warn "whois not installed — skipping domain registration check"
    note "Install with: brew install whois"
    ISSUES+=("WHOIS: whois not installed — domain registration could not be checked")
else
    WHOIS_RAW=$(whois "$BARE_DOMAIN" 2>/dev/null || true)

    if [[ -z "$WHOIS_RAW" ]] || echo "$WHOIS_RAW" | grep -qiE "^(No match|NOT FOUND|No entries found)"; then
        warn "No WHOIS data returned for ${BARE_DOMAIN}"
        ISSUES+=("WHOIS: no data returned for ${BARE_DOMAIN} — registration status unknown")
    else
        # Extract fields — handle multiple common WHOIS formats
        REGISTRAR=$(echo "$WHOIS_RAW" \
            | grep -iE "^\s*(Registrar|Sponsoring Registrar)\s*:" \
            | grep -iv "IANA\|Abuse\|URL\|WHOIS" \
            | head -1 | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' || true)

        # Try high-specificity domain-date fields first (avoids matching "Created:" on
        # a registrar sub-object in Nominet / .co.uk WHOIS, which can be a 1980s date).
        CREATED=$(echo "$WHOIS_RAW" \
            | grep -iE "^\s*(Creation Date|Domain Registration Date|Registered on)\s*:" \
            | head -1 | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' || true)
        # Fallback: generic "created" / "Registered" used by some ccTLDs (.de, .nl, etc.)
        if [[ -z "$CREATED" ]]; then
            CREATED=$(echo "$WHOIS_RAW" \
                | grep -iE "^\s*(created|Registered)\s*:" \
                | grep -iv "Registrar Registration" \
                | head -1 | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' || true)
        fi

        EXPIRES=$(echo "$WHOIS_RAW" \
            | grep -iE "^\s*(Registry Expiry Date|Expiration Date|Registrar Registration Expiration Date|Expiry Date|paid-till|expires)\s*:" \
            | head -1 | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' || true)

        UPDATED=$(echo "$WHOIS_RAW" \
            | grep -iE "^\s*(Updated Date|last-update|Last Modified|Last updated)\s*:" \
            | head -1 | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' || true)

        # Domain status lines — strip ICANN URLs appended after the status code
        STATUSES=$(echo "$WHOIS_RAW" \
            | grep -iE "^\s*Domain Status\s*:" \
            | sed -E 's/^[^:]+:\s*//' | sed 's/^[[:space:]]*//' \
            | sed -E 's/\s+https?:\/\/[^ ]+//' \
            | head -5 || true)

        [[ -n "$REGISTRAR" ]] && row "  Registrar"    "$REGISTRAR"
        [[ -n "$CREATED"   ]] && row "  Registered"   "$CREATED"
        [[ -n "$UPDATED"   ]] && row "  Updated"       "$UPDATED"
        [[ -n "$EXPIRES"   ]] && row "  Expires"       "$EXPIRES"

        if [[ -n "$STATUSES" ]]; then
            while IFS= read -r s; do
                [[ -n "$s" ]] && row "  Status" "$s"
            done <<< "$STATUSES"
        fi

        echo ""

        # Domain expiry countdown
        if [[ -z "$EXPIRES" ]]; then
            warn "Expiry date not found in WHOIS data"
            ISSUES+=("WHOIS: expiry date not found in WHOIS data for ${BARE_DOMAIN}")
        elif ! command -v python3 &>/dev/null; then
            warn "python3 not available — cannot calculate days until expiry"
            ISSUES+=("WHOIS: could not calculate expiry — python3 not available")
        else
            DOMAIN_DAYS=$(echo "$EXPIRES" | python3 -c "
import sys, locale
locale.setlocale(locale.LC_TIME, 'C')
from datetime import datetime, timezone
result = '?'
raw = sys.stdin.read().strip().split()[0]
for fmt in ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%d', '%d-%b-%Y', '%d/%m/%Y',
            '%Y.%m.%d', '%d.%m.%Y', '%m/%d/%Y'):
    try:
        exp = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        result = str((exp - datetime.now(timezone.utc)).days)
        break
    except ValueError:
        pass
print(result)
" 2>/dev/null || echo "?")

            if [[ "$DOMAIN_DAYS" =~ ^-?[0-9]+$ ]]; then
                row "  Days until expiry" "${DOMAIN_DAYS}d"
                if (( DOMAIN_DAYS < 0 )); then
                    bad "Domain registration EXPIRED ${DOMAIN_DAYS#-} days ago"
                    ISSUES+=("WHOIS: domain ${BARE_DOMAIN} registration has EXPIRED")
                elif (( DOMAIN_DAYS <= 14 )); then
                    bad "Domain expires in ${DOMAIN_DAYS} days — renew immediately!"
                    ISSUES+=("WHOIS: domain ${BARE_DOMAIN} expires in ${DOMAIN_DAYS} days (critical)")
                elif (( DOMAIN_DAYS <= 30 )); then
                    warn "Domain expires in ${DOMAIN_DAYS} days — renew soon"
                    ISSUES+=("WHOIS: domain ${BARE_DOMAIN} expires in ${DOMAIN_DAYS} days")
                else
                    good "Domain registration valid for ${DOMAIN_DAYS} more days"
                    POSITIVES+=("Domain registration valid for ${DOMAIN_DAYS} more days")
                fi
            else
                warn "Could not parse expiry date: ${EXPIRES}"
                ISSUES+=("WHOIS: could not parse expiry date for ${BARE_DOMAIN} — verify manually")
            fi
        fi

        # Transfer lock
        if echo "$STATUSES" | grep -qiE "clientTransferProhibited|serverTransferProhibited"; then
            good "Transfer lock active (registrar-locked)"
            POSITIVES+=("Domain transfer lock is active")
        else
            note "No transfer lock detected — domain may be transferable"
        fi
    fi
fi

# ─────────────────────────────────────────────────────────────
# 2. SSL CERTIFICATES
# ─────────────────────────────────────────────────────────────
section "2. SSL CERTIFICATES"

check_ssl() {
    local d="$1" result_var="$2"
    local this_ok=true

    echo -e "  ${BLD}${d}${RST}"
    echo -e "  $(printf '·%.0s' {1..44})"

    local raw_cert cert_pem ssl_info
    raw_cert=$(echo | openssl s_client -connect "${d}:443" -servername "$d" 2>/dev/null || true)
    cert_pem=$(echo "$raw_cert" | openssl x509 2>/dev/null || true)

    if [[ -z "$cert_pem" ]]; then
        local conn_err
        conn_err=$(echo "$raw_cert" | grep -iE "error|unable|refused|timed out|no route" | head -1 | sed 's/^ *//' || true)
        bad "SSL connection failed${conn_err:+ — ${conn_err}}"
        ISSUES+=("SSL: could not retrieve certificate for ${d}")
        eval "$result_var=false"
        return
    fi

    ssl_info=$(echo "$cert_pem" | openssl x509 -noout -subject -issuer -dates 2>/dev/null || true)

    local issuer not_before not_after
    issuer=$(echo "$ssl_info"    | grep 'issuer='    | sed 's/issuer=//'    | sed 's/^ *//')
    not_before=$(echo "$ssl_info" | grep 'notBefore=' | sed 's/notBefore=//'  | sed 's/^ *//')
    not_after=$(echo "$ssl_info"  | grep 'notAfter='  | sed 's/notAfter=//'   | sed 's/^ *//')

    row "  Issuer"     "$issuer"
    row "  Valid from" "$not_before"
    row "  Expires"    "$not_after"

    # Days until expiry
    if command -v python3 &>/dev/null && [[ -n "$not_after" ]]; then
        local days_left
        days_left=$(python3 -c "
from datetime import datetime
result = '?'
for fmt in ('%b %d %H:%M:%S %Y %Z', '%b  %d %H:%M:%S %Y %Z'):
    try:
        exp = datetime.strptime('${not_after}', fmt)
        result = str((exp - datetime.utcnow()).days)
        break
    except ValueError:
        pass
print(result)
" 2>/dev/null || echo "?")
        if [[ "$days_left" =~ ^-?[0-9]+$ ]]; then
            row "  Days until expiry" "${days_left}d"
            if (( days_left < 0 )); then
                bad "Certificate EXPIRED ${days_left#-} days ago"
                ISSUES+=("SSL: certificate for ${d} has EXPIRED")
                this_ok=false
            elif (( days_left < 14 )); then
                bad "Certificate expires in ${days_left} days!"
                ISSUES+=("SSL: certificate for ${d} expires in ${days_left} days (critical)")
                this_ok=false
            elif (( days_left < 30 )); then
                warn "Certificate expires in ${days_left} days"
                ISSUES+=("SSL: certificate for ${d} expires soon (${days_left} days)")
            else
                good "Certificate valid for ${days_left} more days"
            fi
        fi
    fi

    # TLS version
    local tls_ver
    tls_ver=$(echo "$raw_cert" | grep -i "^    Protocol" | awk '{print $NF}' | head -1 || true)
    [[ -n "$tls_ver" ]] && row "  TLS version" "$tls_ver"

    # SAN coverage check — does cert cover this domain?
    local sans d_lower covered
    sans=$(echo "$cert_pem" | openssl x509 -noout -ext subjectAltName 2>/dev/null \
           | grep -oE 'DNS:[^,]+' | sed 's/DNS://' | tr -d ' ' | tr '[:upper:]' '[:lower:]' || true)
    d_lower=$(echo "$d" | tr '[:upper:]' '[:lower:]')
    covered=false

    while IFS= read -r san; do
        [[ -z "$san" ]] && continue
        if [[ "$san" == \*.* ]]; then
            local base="${san#\*.}"
            [[ "$d_lower" == *."$base" || "$d_lower" == "$base" ]] && { covered=true; break; }
        elif [[ "$san" == "$d_lower" ]]; then
            covered=true; break
        fi
    done <<< "$sans"

    if $covered; then
        good "Certificate covers ${d}"
    else
        bad "Certificate does NOT cover ${d}"
        note "SANs on cert: $(echo "$sans" | tr '\n' ' ')"
        ISSUES+=("SSL: certificate does not cover ${d}")
        this_ok=false
    fi

    if $this_ok; then eval "$result_var=true"; else eval "$result_var=false"; fi
}

check_ssl "$BARE_DOMAIN" SSL_BARE_OK
check_ssl "$WWW_DOMAIN"  SSL_WWW_OK

# ─────────────────────────────────────────────────────────────
# 3. A RECORDS (PRESSABLE RANGE)
# ─────────────────────────────────────────────────────────────
section "3. A RECORDS (PRESSABLE RANGE CHECK)"

note "Expected IP ranges: 199.16.172.1–254 and 199.16.173.1–254"
echo ""

check_a_records() {
    local d="$1"
    echo -e "  ${BLD}${d}${RST}"

    local records
    records=$(dig +short A "$d" @8.8.8.8 2>/dev/null \
              | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -10 || true)

    if [[ -z "$records" ]]; then
        bad "No A records found for ${d}"
        ISSUES+=("DNS: no A records found for ${d}")
        echo ""
        return
    fi

    local all_ok=true cf_found=false
    while IFS= read -r ip; do
        [[ -z "$ip" ]] && continue
        if is_pressable_ip "$ip"; then
            good "${ip}  —  expected range"
        elif is_cloudflare_ip "$ip"; then
            warn "${ip}  —  proxied behind Cloudflare"
            ISSUES+=("DNS: A record for ${d} (${ip}) is a Cloudflare proxy — SSL provisioning may not work")
            all_ok=false
            cf_found=true
        else
            bad "${ip}  —  NOT in expected range"
            ISSUES+=("DNS: A record for ${d} (${ip}) is not in the expected IP range")
            all_ok=false
        fi
    done <<< "$records"

    if $cf_found; then
        local hp_response
        hp_response=$(curl -fsS -L --max-time 8 "https://${d}/.well-known/hosting-provider" 2>/dev/null || true)
        if echo "$hp_response" | grep -qi "pressable"; then
            note "Hosting provider: proxied through Cloudflare, but resolves to Pressable"
        elif [[ -n "$hp_response" ]]; then
            note "Hosting provider: proxied through Cloudflare — /.well-known/hosting-provider returned: ${hp_response}"
        else
            note "Hosting provider: proxied through Cloudflare — /.well-known/hosting-provider did not respond"
        fi
    fi

    if $all_ok; then POSITIVES+=("A records for ${d} all point to the expected range"); fi
    echo ""
}

check_a_records "$BARE_DOMAIN"
check_a_records "$WWW_DOMAIN"

# ─────────────────────────────────────────────────────────────
# 4. PROBLEMATIC RECORD TYPES
# ─────────────────────────────────────────────────────────────
section "4. PROBLEMATIC RECORD TYPES"

note "AAAA records must be absent; CAA records, if present, must allow Let's Encrypt and Google"
echo ""

check_absent() {
    local d="$1" rtype="$2" reason="$3"
    local result
    # Strip lines ending with '.' — these are CNAME chain artifacts from dig +short,
    # not actual records of the queried type (e.g. AAAA showing a CNAME target).
    result=$(dig +short "$rtype" "$d" @8.8.8.8 2>/dev/null | grep -v '\.$' | head -5 || true)

    if [[ -n "$result" ]]; then
        bad "${rtype} records present on ${d}"
        note "Issue: ${reason}"
        while IFS= read -r r; do
            [[ -n "$r" ]] && note "  ${r}"
        done <<< "$result"
        ISSUES+=("DNS: ${rtype} record present on ${d} — ${reason}")
    else
        good "No ${rtype} records on ${d}"
    fi
}

# CAA records list which certificate authorities may issue certificates for a
# domain. Pressable certificates can come from Let's Encrypt (letsencrypt.org)
# or Google Trust Services (pki.goog), so CAA records are fine as long as their
# "issue" entries allow BOTH. No CAA records at all means any CA may issue.
check_caa() {
    local d="$1"
    local result
    # Same CNAME-artifact filter as check_absent.
    result=$(dig +short CAA "$d" @8.8.8.8 2>/dev/null | grep -v '\.$' | head -20 || true)

    if [[ -z "$result" ]]; then
        good "No CAA records on ${d}"
        return
    fi

    # Each line looks like: 0 issue "letsencrypt.org; accounturi=..."
    # Keep only "issue" entries (not "issuewild" or "iodef"), take the CA name
    # before any ';' parameters, strip quotes and lowercase it.
    local allowed
    allowed=$(echo "$result" | awk 'tolower($2) == "issue" { $1=""; $2=""; print }' \
              | tr -d '"' | cut -d';' -f1 | sed 's/[[:space:]]//g' | tr '[:upper:]' '[:lower:]' \
              | sort -u || true)

    local missing=()
    echo "$allowed" | grep -qx 'letsencrypt.org' || missing+=("letsencrypt.org")
    echo "$allowed" | grep -qx 'pki.goog'        || missing+=("pki.goog")

    if (( ${#missing[@]} == 0 )); then
        good "CAA records present on ${d} — they allow Let's Encrypt and Google, so this is fine"
        while IFS= read -r r; do
            [[ -n "$r" ]] && note "  ${r}"
        done <<< "$result"
    else
        bad "CAA records on ${d} do not allow: ${missing[*]}"
        note "Issue: certificates can't be issued by a CA the CAA records leave out"
        while IFS= read -r r; do
            [[ -n "$r" ]] && note "  ${r}"
        done <<< "$result"
        ISSUES+=("DNS: CAA records on ${d} do not allow ${missing[*]} — add issue records for both letsencrypt.org and pki.goog, or remove CAA")
    fi
}

for dom in "$BARE_DOMAIN" "$WWW_DOMAIN"; do
    echo -e "  ${BLD}${dom}${RST}"
    check_absent "$dom" "AAAA"   "IPv6 addresses can break SSL provisioning"
    check_caa    "$dom"
done

# ─────────────────────────────────────────────────────────────
# 5. DNSSEC STATUS
# ─────────────────────────────────────────────────────────────
section "5. DNSSEC STATUS"

note "DNSSEC that is signed and validates correctly is fine; broken DNSSEC blocks SSL provisioning"
echo ""

# Works out one of these for a name, using Google's validating resolver (8.8.8.8):
#   • not active        — no signatures and no DS record            → passing
#   • signed properly   — signed and the resolver validates it (AD) → noted, should be fine
#   • broken            — validation fails (SERVFAIL), signed but no
#                         chain of trust, or DS record but unsigned  → issue
check_dnssec() {
    local d="$1"
    echo -e "  ${BLD}${d}${RST}"

    # 1. Does the name resolve at all through a validating resolver?
    #    SERVFAIL that goes away with +cd ("checking disabled") means the
    #    DNSSEC signatures don't match — the classic stale DS record after a
    #    DNS provider move.
    local status cd_status
    status=$(dig A "$d" @8.8.8.8 2>/dev/null | grep -o 'status: [A-Z]*' | awk '{print $2}' | head -1 || true)
    if [[ "$status" == "SERVFAIL" ]]; then
        cd_status=$(dig +cd A "$d" @8.8.8.8 2>/dev/null | grep -o 'status: [A-Z]*' | awk '{print $2}' | head -1 || true)
        if [[ "$cd_status" == "NOERROR" ]]; then
            bad "DNSSEC validation FAILS — lookups only work with validation switched off"
            note "Usually a DS record at the registrar that doesn't match the zone's keys"
            ISSUES+=("DNSSEC: validation fails for ${d} (SERVFAIL) — fix or remove the DS record at the registrar")
        else
            bad "Lookup fails (SERVFAIL) even with validation off — DNS itself is broken"
            ISSUES+=("DNS: ${d} returns SERVFAIL — nameservers not answering correctly")
        fi
        return
    fi

    # 2. Is the name signed, and does the resolver validate it?
    #    If the name is a CNAME (common for www), look at the CNAME record
    #    itself: the target (e.g. a Pressable hostname) can be unsigned, which
    #    would clear the AD flag on an A lookup even though this zone is fine.
    local qtype="A"
    if [[ -n "$(dig +short CNAME "$d" @8.8.8.8 2>/dev/null || true)" ]]; then
        qtype="CNAME"
    fi
    local answer rrsig flags_line ad=false
    answer=$(dig +dnssec "$qtype" "$d" @8.8.8.8 2>/dev/null || true)
    rrsig=$(echo "$answer" | grep -E "^[^;].*[[:space:]]RRSIG[[:space:]]" | head -1 || true)
    flags_line=$(echo "$answer" | grep "^;; flags:" | head -1 || true)
    echo "$flags_line" | grep -qw "ad" && ad=true

    # 3. Is there a DS record at the parent (registrar side)? Only exists at a
    #    zone's apex, so it's normally empty for www.
    local ds
    ds=$(dig +short DS "$d" @8.8.8.8 2>/dev/null | grep -v '\.$' | head -2 || true)

    if [[ -z "$rrsig" && -z "$ds" ]]; then
        good "DNSSEC not active"
        POSITIVES+=("DNSSEC not active on ${d}")
    elif [[ -n "$rrsig" ]] && $ad; then
        warn "DNSSEC is enabled and signed properly (validates via 8.8.8.8) — should be fine for SSL"
        note "$flags_line"
        [[ -n "$ds" ]] && note "DS record present at registrar"
        NOTICES+=("DNSSEC: enabled on ${d} but signed properly — should not affect SSL")
    elif [[ -n "$rrsig" ]]; then
        bad "Zone is signed but not validated — no chain of trust"
        note "Usually no DS record at the registrar, or one that doesn't match"
        [[ -n "$flags_line" ]] && note "$flags_line"
        ISSUES+=("DNSSEC: ${d} is signed but doesn't validate — add the correct DS record at the registrar, or disable DNSSEC")
    else
        bad "DS record at registrar but the zone isn't signed"
        while IFS= read -r r; do
            [[ -n "$r" ]] && note "  ${r}"
        done <<< "$ds"
        ISSUES+=("DNSSEC: DS record for ${d} but the zone isn't signed — remove the DS record at the registrar")
    fi
}

check_dnssec "$BARE_DOMAIN"
check_dnssec "$WWW_DOMAIN"

# ─────────────────────────────────────────────────────────────
# 6. SUMMARY
# ─────────────────────────────────────────────────────────────
section "6. SUMMARY"

# Add SSL results to positives
$SSL_BARE_OK && POSITIVES+=("SSL certificate valid and covers ${BARE_DOMAIN}")
$SSL_WWW_OK  && POSITIVES+=("SSL certificate valid and covers ${WWW_DOMAIN}")

if (( ${#POSITIVES[@]} > 0 )); then
    echo -e "  ${PRI}✓ Passing:${RST}"
    for p in "${POSITIVES[@]}"; do good "$p"; done
    echo ""
fi

if (( ${#NOTICES[@]} > 0 )); then
    echo -e "  ${PRI}⚠ To note:${RST}"
    for n in "${NOTICES[@]}"; do warn "$n"; done
    echo ""
fi

if (( ${#ISSUES[@]} > 0 )); then
    echo -e "  ${PRI}✗ Issues to resolve:${RST}"
    for issue in "${ISSUES[@]}"; do bad "$issue"; done
else
    if $SSL_BARE_OK || $SSL_WWW_OK; then
        good "All checks passed — SSL is functioning correctly"
    else
        good "All checks passed — domain is ready for SSL provisioning"
    fi
fi

echo ""
echo -e "  ${GRY}↳ Common resolutions:${RST}"
echo -e "  ${GRY}  • Wrong A record IP : Update DNS to 199.16.172.x or 199.16.173.x${RST}"
echo -e "  ${GRY}  • Cloudflare proxy  : Disable Cloudflare proxy (orange cloud → grey) or use Full SSL mode${RST}"
echo -e "  ${GRY}  • AAAA records      : Remove IPv6 records from DNS${RST}"
echo -e "  ${GRY}  • CAA records       : Remove, or allow both letsencrypt.org and pki.goog${RST}"
echo -e "  ${GRY}  • Broken DNSSEC     : Fix the DS record at the registrar, or disable DNSSEC — may take up to 48 hrs${RST}"
echo -e "  ${GRY}  • Domain expiry     : Renew registration via your registrar immediately${RST}"
echo ""

# ── Save report ───────────────────────────────────────────────
kill "$TAIL_PID" 2>/dev/null || true; wait "$TAIL_PID" 2>/dev/null || true; sleep 0.2
exec 1>&3 2>&3 3>&-

_PY=$(mktemp)
cat > "$_PY" <<'PYEOF'
import sys, re

with open(sys.argv[1], 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

# Strip ANSI escape codes
content = re.sub(r'\033\[[0-9;]*m', '', content)

# Replace box-drawing and symbol characters with ASCII equivalents
replacements = {
    '┌': '+', '─': '-', '┐': '+',
    '└': '+', '┘': '+', '│': '|',
    '—': '--', '–': '-', '→': '->',
    '…': '...', '×': 'x', '↳': '>',
    '⚠': '!', '✓': '+', '✗': 'x',
    '•': '*', '·': '.',
}
for char, replacement in replacements.items():
    content = content.replace(char, replacement)

with open(sys.argv[2], 'w', encoding='utf-8') as f:
    f.write(content)
PYEOF

if python3 "$_PY" "$REPORT_TMPFILE" "$REPORT_FILENAME"; then
    rm -f "$REPORT_TMPFILE" "$_PY"
    printf "\033[3;38;2;136;146;160m  Report saved: %s\033[0m\n" "$REPORT_BASENAME"
else
    printf "\033[33m  Could not write report to: %s\033[0m\n" "$REPORT_FILENAME"
    rm -f "$REPORT_TMPFILE" "$_PY"
fi
