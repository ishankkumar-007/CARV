#!/bin/bash
# CARV Quick Start Script

echo "================================="
echo "CARV - Quick Start Script"
echo "================================="
echo ""

# Check if carvctl exists
if [ ! -f "./carvctl" ]; then
    echo "Error: carvctl not found in current directory"
    echo "Please run this script from the cns_lab10 directory"
    exit 1
fi

# Make executable
chmod +x ./carvctl

echo "Testing CARV Installation..."
echo ""

# Test 1: Generate default policy
echo "[Test 1] Generating default policy..."
./carvctl --generate-policy configs/policy_default.json
echo ""

# Test 2: Replay normal trace
echo "[Test 2] Replaying normal trace (should have NO alerts)..."
./carvctl --replay traces/normal_trace.log --config configs/policy.json --output logs/normal_test.log --summary
echo ""

# Test 3: Replay anomalous trace
echo "[Test 3] Replaying anomalous trace (should detect 5+ anomalies)..."
./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --output logs/anomaly_test.log --summary
echo ""

echo "================================="
echo "Quick Start Complete!"
echo "================================="
echo ""
echo "Output files:"
echo "  - logs/normal_test.log    (normal trace alerts)"
echo "  - logs/anomaly_test.log   (anomaly detection alerts)"
echo ""
echo "Next steps:"
echo "  1. Review alert logs in the logs/ directory"
echo "  2. Examine sample traces in traces/ directory"
echo "  3. Customize policy.json for your needs"
echo "  4. Set up QEMU for live monitoring (see README.md)"
echo ""
echo "For help: ./carvctl --help"
echo ""
