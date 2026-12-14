#!/usr/bin/env bash
# Run Suricata in offline mode on CIC-IDS2017 Friday PCAP.
#
# Usage:
#   bash scripts/run_suricata.sh [pcap_path]
#
# Default pcap: data/raw/cic_pcap/Friday-WorkingHours.pcap
# Output: data/raw/cic_pcap/suricata_output/ (eve.json, fast.log, stats.log)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PCAP="${1:-$PROJECT_ROOT/data/raw/cic_pcap/Friday-WorkingHours.pcap}"
OUTPUT_DIR="$PROJECT_ROOT/data/raw/cic_pcap/suricata_output"

# ---------------------------------------------------------------------------
# 1. Check prerequisites
# ---------------------------------------------------------------------------
if ! command -v suricata &>/dev/null; then
    echo "ERROR: suricata not found. Install with: brew install suricata"
    exit 1
fi

if [ ! -f "$PCAP" ]; then
    echo "ERROR: PCAP not found at $PCAP"
    echo "Move the Friday-WorkingHours.pcap into data/raw/cic_pcap/"
    exit 1
fi

# ---------------------------------------------------------------------------
# 2. Update rules (ET Open ruleset)
# ---------------------------------------------------------------------------
echo "=== Updating Suricata rules (ET Open) ==="
suricata-update --no-test 2>&1 | tail -5
echo ""

# ---------------------------------------------------------------------------
# 3. Prepare output directory
# ---------------------------------------------------------------------------
mkdir -p "$OUTPUT_DIR"

# ---------------------------------------------------------------------------
# 4. Record environment info
# ---------------------------------------------------------------------------
SURICATA_VERSION=$(suricata --build-info 2>/dev/null | head -1 || suricata -V 2>&1 | head -1)
RULE_COUNT=$(suricata-update list-enabled-sources 2>/dev/null | wc -l || echo "unknown")

cat > "$OUTPUT_DIR/run_info.json" <<RUNEOF
{
  "suricata_version": "$SURICATA_VERSION",
  "rule_sources": "ET Open (suricata-update default)",
  "enabled_sources_count": $RULE_COUNT,
  "pcap": "$(basename "$PCAP")",
  "pcap_size_bytes": $(stat -f%z "$PCAP" 2>/dev/null || stat -c%s "$PCAP" 2>/dev/null || echo 0),
  "run_date": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "checksum_disable": true,
  "notes": "Checksum validation disabled (-k none) because CIC PCAP checksums are invalid"
}
RUNEOF

echo "=== Suricata info ==="
echo "  Version: $SURICATA_VERSION"
echo "  PCAP:    $PCAP"
echo "  Output:  $OUTPUT_DIR"
echo ""

# ---------------------------------------------------------------------------
# 5. Run Suricata offline
# ---------------------------------------------------------------------------
echo "=== Running Suricata on PCAP (this may take several minutes) ==="
suricata -r "$PCAP" \
    -k none \
    -l "$OUTPUT_DIR" \
    --set "outputs.0.eve-log.filename=eve.json" \
    2>&1 | tee "$OUTPUT_DIR/suricata_stderr.log"

# ---------------------------------------------------------------------------
# 6. Summary
# ---------------------------------------------------------------------------
echo ""
echo "=== Suricata run complete ==="
if [ -f "$OUTPUT_DIR/eve.json" ]; then
    ALERT_COUNT=$(grep -c '"event_type":"alert"' "$OUTPUT_DIR/eve.json" 2>/dev/null || echo 0)
    TOTAL_EVENTS=$(wc -l < "$OUTPUT_DIR/eve.json" | tr -d ' ')
    echo "  Total events in eve.json: $TOTAL_EVENTS"
    echo "  Alert events: $ALERT_COUNT"
else
    echo "  WARNING: eve.json not found in output directory"
fi

if [ -f "$OUTPUT_DIR/fast.log" ]; then
    FAST_LINES=$(wc -l < "$OUTPUT_DIR/fast.log" | tr -d ' ')
    echo "  Lines in fast.log: $FAST_LINES"
fi

echo ""
echo "Output files:"
ls -lh "$OUTPUT_DIR/"
