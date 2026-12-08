#!/bin/bash
set -e

if command -v apt-get >/dev/null; then
    echo "Ubuntu/Debian detected. Installing dependencies..."
    sudo apt-get update
    sudo apt-get install -y cmake gcc g++ zlib1g-dev liblzma-dev libsqlite3-dev python3 make
elif command -v pacman >/dev/null; then
    echo "Arch Linux detected. Installing dependencies..."
    sudo pacman -Syu --needed cmake gcc zlib xz sqlite python make
else
    echo "Unsupported OS. Please install cmake, gcc, zlib, liblzma, and SQLite 3 and Python 3 manually."
    exit 1
fi

echo "Dependencies installed successfully!"
