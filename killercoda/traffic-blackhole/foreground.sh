#!/bin/bash
echo "Setting up the shop (about a minute)..."
while [ ! -f /tmp/.shop-ready ]; do sleep 2; done
echo "Ready. Run: probe"
