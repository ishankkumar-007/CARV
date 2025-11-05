#!/bin/bash
# Start QEMU for firmware/boot monitoring (no OS needed)
# This will continuously attempt to boot, generating events for CARV to monitor

QMP_SOCKET="/tmp/qmp-sock"

# Remove old socket if exists
rm -f "$QMP_SOCKET"

echo "=========================================="
echo "QEMU Firmware Boot Loop for CARV Testing"
echo "=========================================="
echo ""
echo "This VM will repeatedly attempt to boot (no OS)."
echo "CARV can monitor firmware initialization and boot events."
echo ""
echo "QMP Socket: $QMP_SOCKET"
echo ""

# Create a very small disk if it doesn't exist
if [ ! -f "minimal_test.img" ]; then
    qemu-img create -f qcow2 minimal_test.img 100M
    echo "Created minimal disk: minimal_test.img"
fi

echo "Starting QEMU..."
echo "Press Ctrl+C to stop"
echo ""
echo "In another terminal, run:"
echo "  ./carvctl --vm $QMP_SOCKET --config configs/policy.json --output logs/firmware_test.log"
echo ""
sleep 2

qemu-system-x86_64 \
    -m 256M \
    -drive file=minimal_test.img,format=qcow2 \
    -qmp unix:"$QMP_SOCKET",server,nowait \
    -nographic \
    -serial stdio

# If it exits, socket cleanup
rm -f "$QMP_SOCKET"
