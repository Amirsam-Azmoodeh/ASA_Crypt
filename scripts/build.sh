#!/bin/bash
# Build ASA-Crypt package

set -e

echo "📦 Building ASA-Crypt package..."

# Clean previous builds
rm -rf build/ dist/ *.egg-info

# Install build dependencies
pip install build twine

# Build package
python -m build

echo ""
echo "✅ Build complete!"
echo ""
echo "To upload to PyPI, run:"
echo "  twine upload dist/*"