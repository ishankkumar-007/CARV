#!/bin/bash
# CARV Installation Verification Script

echo "========================================"
echo "CARV Installation Verification"
echo "========================================"
echo ""

PASSED=0
FAILED=0

# Function to check file exists
check_file() {
    if [ -f "$1" ]; then
        echo "✓ $1"
        ((PASSED++))
    else
        echo "✗ MISSING: $1"
        ((FAILED++))
    fi
}

# Function to check directory exists
check_dir() {
    if [ -d "$1" ]; then
        echo "✓ $1/"
        ((PASSED++))
    else
        echo "✗ MISSING: $1/"
        ((FAILED++))
    fi
}

echo "Checking directory structure..."
check_dir "carv"
check_dir "configs"
check_dir "traces"
check_dir "logs"
check_dir "docs"
echo ""

echo "Checking core files..."
check_file "carvctl"
check_file "carv/__init__.py"
check_file "carv/event_listener.py"
check_file "carv/context_builder.py"
check_file "carv/context_evaluator.py"
check_file "carv/alert_engine.py"
echo ""

echo "Checking configuration files..."
check_file "configs/policy.json"
echo ""

echo "Checking trace files..."
check_file "traces/normal_trace.log"
check_file "traces/anomalous_trace.log"
echo ""

echo "Checking documentation..."
check_file "README.md"
check_file "docs/report.md"
check_file "DELIVERABLES.md"
echo ""

echo "Checking helper scripts..."
check_file "quickstart.sh"
check_file "setup_qemu.sh"
echo ""

echo "Checking executable permissions..."
if [ -x "carvctl" ]; then
    echo "✓ carvctl is executable"
    ((PASSED++))
else
    echo "✗ carvctl is not executable"
    ((FAILED++))
fi

if [ -x "quickstart.sh" ]; then
    echo "✓ quickstart.sh is executable"
    ((PASSED++))
else
    echo "✗ quickstart.sh is not executable"
    ((FAILED++))
fi
echo ""

echo "Checking Python syntax..."
python3 -m py_compile carv/*.py 2>/dev/null
if [ $? -eq 0 ]; then
    echo "✓ All Python files compile successfully"
    ((PASSED++))
else
    echo "✗ Python syntax errors detected"
    ((FAILED++))
fi
echo ""

echo "Running functional tests..."
echo ""

echo "Test 1: Help command"
if ./carvctl --help &>/dev/null; then
    echo "✓ Help command works"
    ((PASSED++))
else
    echo "✗ Help command failed"
    ((FAILED++))
fi

echo "Test 2: Version command"
if ./carvctl --version &>/dev/null; then
    echo "✓ Version command works"
    ((PASSED++))
else
    echo "✗ Version command failed"
    ((FAILED++))
fi

echo "Test 3: Policy generation"
./carvctl --generate-policy /tmp/test_policy.json &>/dev/null
if [ -f "/tmp/test_policy.json" ]; then
    echo "✓ Policy generation works"
    ((PASSED++))
    rm -f /tmp/test_policy.json
else
    echo "✗ Policy generation failed"
    ((FAILED++))
fi

echo "Test 4: Normal trace replay (should produce 0 alerts)"
OUTPUT=$(./carvctl --replay traces/normal_trace.log --config configs/policy.json --output /tmp/test_normal.log --summary 2>&1)
echo "$OUTPUT" | grep -q "Total Alerts: 0"
if [ $? -eq 0 ]; then
    echo "✓ Normal trace produces no false positives"
    ((PASSED++))
    rm -f /tmp/test_normal.log
else
    echo "✗ Normal trace test failed"
    ((FAILED++))
fi

echo "Test 5: Anomalous trace replay (should produce alerts)"
OUTPUT=$(./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --output /tmp/test_anomaly.log --summary 2>&1)
echo "$OUTPUT" | grep -q "Total Alerts:"
if [ $? -eq 0 ]; then
    ALERT_COUNT=$(echo "$OUTPUT" | grep "Total Alerts:" | head -1 | awk '{print $3}')
    if [ "$ALERT_COUNT" -gt 0 ] 2>/dev/null; then
        echo "✓ Anomalous trace detection works ($ALERT_COUNT alerts)"
        ((PASSED++))
    else
        echo "✗ No alerts generated for anomalous trace"
        ((FAILED++))
    fi
    rm -f /tmp/test_anomaly.log
else
    echo "✗ Anomalous trace test failed"
    ((FAILED++))
fi
echo ""

echo "========================================"
echo "Verification Results"
echo "========================================"
echo "Passed: $PASSED"
echo "Failed: $FAILED"
echo ""

if [ $FAILED -eq 0 ]; then
    echo "✓✓✓ ALL TESTS PASSED ✓✓✓"
    echo ""
    echo "CARV is correctly installed and working!"
    echo ""
    echo "Next steps:"
    echo "  1. Run ./quickstart.sh for a quick demo"
    echo "  2. Read README.md for usage instructions"
    echo "  3. Review docs/report.md for technical details"
    echo "  4. Run ./setup_qemu.sh to configure QEMU for live monitoring"
    echo ""
    exit 0
else
    echo "✗✗✗ SOME TESTS FAILED ✗✗✗"
    echo ""
    echo "Please check the failed items above."
    echo "Ensure you're running this script from the cns_lab10 directory."
    echo ""
    exit 1
fi
