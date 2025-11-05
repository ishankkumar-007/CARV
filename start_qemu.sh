#!/bin/bash
# Start QEMU VM with QMP and tracing enabled

DISK_IMAGE="${1:-test_vm.img}"
QMP_SOCKET="/tmp/qmp-sock"

# Remove old socket if exists
rm -f "$QMP_SOCKET"

echo "Starting QEMU VM..."
echo "  Disk: $DISK_IMAGE"
echo "  QMP Socket: $QMP_SOCKET"
echo ""
echo "VM will start in the background."
echo "Connect CARV with: ./carvctl --vm $QMP_SOCKET --config configs/policy.json"
echo ""

qemu-system-x86_64 \
    -m 512M \
    -smp 1 \
    -drive file="$DISK_IMAGE",format=qcow2 \
    -qmp unix:"$QMP_SOCKET",server,nowait \
    -nographic \
    -serial stdio &

QEMU_PID=$!
echo "QEMU started with PID: $QEMU_PID"
echo ""
echo "To stop: kill $QEMU_PID"
echo "To see if running: ps -p $QEMU_PID"
echo ""

# Wait a moment for socket to be created
sleep 2

if [ -S "$QMP_SOCKET" ]; then
    echo "✓ QMP socket is ready: $QMP_SOCKET"
else
    echo "✗ QMP socket not created. Check QEMU startup."
fi
